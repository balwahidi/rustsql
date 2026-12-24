use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;

use crate::ast::{
    AggFunc, AlterAlgorithm, AlterLock, AlterOption, AlterTableAction, AlterTableStmt, Assignment,
    BinaryOp, CastType, CheckConstraintAst, ColumnDefAst, ColumnRefAst, CreateIndexStmt,
    CreateTableStmt, CreateTriggerStmt, CreateViewStmt, CteDef, DefaultExprAst, DeleteStmt,
    DropIndexStmt, ExplainFormat, ExplainOptions, Expr, ExprKind, ForeignKeyAst, FulltextMode,
    GeneratedColAst, GrantTarget, Ident, IndexKeyPartAst, InlineForeignKeyAst, InsertMode,
    InsertSource, InsertStmt, IntervalUnit, IntoFile, JoinClause, JoinType, JsonTable,
    JsonTableColumn, JsonTableOn, JsonTableValue, LimitClause, LimitParam, LoadDataDuplicateMode,
    LoadDataStmt, LoadDataTarget, MultiDeleteStmt, MultiDeleteTarget, MultiUpdateStmt, OrderByItem,
    PrivilegeKind, QualifiedTable, QueryBody, SelectLockClause, SelectLockMode, SelectLockWait,
    SelectProjectionItem, SelectStmt, SetAssignment, SetAssignmentTarget, SetAssignmentValue,
    SetOpBranch, SetOpKind, SetOpQuery, SetScope, SetStmt, ShowKind, SortDirection, StatFunc,
    Statement, SubqueryQuantifier, SysVarScope, TableIndexAst, TableLockItem, TableRef,
    TableSource, TriggerDefiner, TriggerEvent, TriggerOrder, TriggerSetTarget, TriggerStmt,
    TriggerTiming, UpdateStmt, UserSpec, ViewCheckOption, WindowFrame, WindowFrameBound,
    WindowFrameOffset, WindowFrameUnit, WindowFunc, WindowSpec,
};
use crate::catalog::{
    GeneratedStorage, IndexExtra, IndexKind, OnDeleteAction, legacy_charset,
    legacy_collation as legacy_collation_of,
};
use crate::collation::Collation;
use crate::error::{Span, SqlError};
use crate::lexer::{Lexer, Token, TokenKind, is_reserved_keyword};
use crate::session::SessionConfig;
use crate::types::{ColumnType, LOB_LONG, LOB_MEDIUM, LOB_PLAIN, LOB_TINY, lob_class_for};

mod ddl;
use ddl::{
    ASCII_DEPRECATED, BINARY_DEPRECATED, NATIONAL_DEPRECATED, NumberModifiers, TableElements,
    TableOptions,
};
mod dml;
mod operators;
mod queries;
pub(crate) use queries::bare_select;

/// Tallest syntax tree (and deepest parser recursion) a statement may have. Binding, evaluation,
/// `Clone` and `Drop` all recurse along the tree, so `server::CONNECTION_THREAD_STACK_BYTES` is
/// sized for this. About MySQL 8.4's own limit at its default `thread_stack`.
pub const MAX_EXPR_DEPTH: usize = 2500;

/// Tables that one query block may join, as in MySQL.
pub const MAX_JOIN_TABLES: usize = 61;

/// Parses a single SQL statement under the provided `SessionConfig` bounds and SQL modes.
///
/// Enforces `max_sql_bytes`, `max_nesting`, `MAX_EXPR_DEPTH`, single-statement input (optional single trailing `;`),
/// and full consumption of all tokens.
pub fn parse_statement<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<Statement<'a>, SqlError> {
    parse_statement_with_param_count(sql, config).map(|(stmt, _)| stmt)
}

// Stage 7: parses a statement and returns the count of `?` parameter placeholders.
pub fn parse_statement_with_param_count<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<(Statement<'a>, usize), SqlError> {
    if sql.len() > config.max_sql_bytes {
        return Err(SqlError::packet_too_large(config.max_sql_bytes));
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

    STATEMENT_HEIGHT.set(parser.peak);
    Ok((stmt, parser.next_placeholder))
}

/// Maximum byte length allowed for internally stored & expanded catalog SQL
/// (`VIEW` definitions after wildcard freezing and `CHECK` constraints after canonicalization).
pub const MAX_STORED_SQL_BYTES: usize = 1024 * 1024;

/// Parses a standalone SQL expression (used for persisted `CHECK` constraint validation/evaluation).
pub fn parse_expr_standalone<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<Expr<'a>, SqlError> {
    let max_bytes = config.max_sql_bytes.max(MAX_STORED_SQL_BYTES);
    if sql.len() > max_bytes {
        return Err(SqlError::limit_exceeded(
            format!("SQL expression exceeds maximum allowed size of {max_bytes} bytes"),
            Some(Span::new(0, sql.len(), 1, 1)),
        ));
    }
    let mut parser = Parser::stored(sql, config)?;
    let expr = parser.parse_expr()?;
    if !matches!(parser.current.kind, TokenKind::Eof) {
        return Err(parser.unexpected_token("end of expression"));
    }
    Ok(expr)
}

/// Parses a standalone SQL query body (`SELECT` / `WITH` / `UNION`) for persisted `VIEW` expansion.
/// Parses a standalone trigger body (either a single statement or `BEGIN ... END`) into owned AST.
pub fn parse_trigger_body_standalone(
    body_sql: &str,
    config: &SessionConfig,
) -> Result<Vec<TriggerStmt<'static>>, SqlError> {
    let mut parser = Parser::new(body_sql, config)?;
    let (stmts, _) = parser.parse_trigger_body()?;
    if matches!(parser.current.kind, TokenKind::Semicolon) {
        parser.advance()?;
    }
    if !matches!(parser.current.kind, TokenKind::Eof) {
        return Err(parser.unexpected_token("end of trigger body"));
    }
    Ok(stmts.into_iter().map(TriggerStmt::into_owned).collect())
}

pub fn parse_query_body_standalone<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<QueryBody<'a>, SqlError> {
    parse_view_body(sql, config).map(|(body, _)| body)
}

/// `parse_query_body_standalone` plus the height of the tree, for `enter_view`.
pub(crate) fn parse_view_body<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<(QueryBody<'a>, usize), SqlError> {
    let max_bytes = config.max_sql_bytes.max(MAX_STORED_SQL_BYTES);
    if sql.len() > max_bytes {
        return Err(SqlError::limit_exceeded(
            format!("SQL query exceeds maximum allowed size of {max_bytes} bytes"),
            Some(Span::new(0, sql.len(), 1, 1)),
        ));
    }
    let mut parser = Parser::stored(sql, config)?;
    let body = parser.parse_query_body()?;
    if matches!(parser.current.kind, TokenKind::Semicolon) {
        parser.advance()?;
    }
    if !matches!(parser.current.kind, TokenKind::Eof) {
        return Err(parser.unexpected_token("end of query"));
    }
    Ok((body, parser.height))
}

thread_local! {
    /// Tallest tree of the statement parsed last on this thread, which is the one running.
    static STATEMENT_HEIGHT: Cell<usize> = const { Cell::new(0) };
    /// Views being expanded on this thread, and the summed tree heights of their bodies.
    static VIEW_EXPANSION: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// Height of the tree of the statement parsed last on this thread.
pub(crate) fn statement_height() -> usize {
    STATEMENT_HEIGHT.get()
}

/// Declares that a statement of this height, parsed earlier, runs next.
pub(crate) fn set_statement_height(height: usize) {
    STATEMENT_HEIGHT.set(height);
}

/// One level of view expansion; leaving its scope releases the level.
pub(crate) struct ViewExpansion {
    height: usize,
}

impl Drop for ViewExpansion {
    fn drop(&mut self) {
        VIEW_EXPANSION.with(|v| {
            let (levels, height) = v.get();
            v.set((levels - 1, height - self.height));
        });
    }
}

/// Views nest by name, so no single parse bounds them: a chain of views shares one level limit,
/// and shares the tree height limit with the statement that reads it (which may call the view
/// from the bottom of a tall expression).
pub(crate) fn enter_view(
    height: usize,
    config: &SessionConfig,
    span: Option<Span>,
) -> Result<ViewExpansion, SqlError> {
    let (levels, total) = VIEW_EXPANSION.with(Cell::get);
    if levels >= config.max_nesting {
        return Err(SqlError::select_nesting(span));
    }
    if STATEMENT_HEIGHT.get() + total + height > MAX_EXPR_DEPTH {
        return Err(SqlError::stack_overrun(MAX_EXPR_DEPTH, span));
    }
    VIEW_EXPANSION.with(|v| v.set((levels + 1, total + height)));
    Ok(ViewExpansion { height })
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token<'a>,
    peeked: Option<Token<'a>>,
    last_token_end: usize,
    /// Query blocks (subqueries, derived tables, CTEs) allowed inside each other.
    current_exec_comment: Option<usize>,
    last_token_exec_comment: Option<usize>,
    max_nesting: usize,
    query_depth: usize,
    /// Parser recursion depth.
    depth: usize,
    /// Tree height of the expression or query returned last.
    height: usize,
    /// Tallest tree completed inside the node being built (see `framed`).
    peak: usize,
    /// The current `(` in `FROM` follows one already known not to start a query.
    in_join_parens: bool,
    next_placeholder: usize,
    /// `||` concatenates.
    pipes_as_concat: bool,
    /// The column type `REAL` is `FLOAT`.
    real_as_float: bool,
    /// Where each `||` concatenation starts and ends.
    concat_chains: Vec<(usize, usize)>,
    /// The end of the last string written in pieces, and its first piece.
    joined_literal: Option<(usize, Cow<'a, str>)>,
    /// The next `SELECT` is the statement itself, which may say `INTO`.
    into_allowed: bool,
    /// A `WITH` list read before it was known what it introduces.
    pending_ctes: Option<Vec<CteDef<'a>>>,
    /// The `WINDOW` clause of the `SELECT` parsed last, for its `ORDER BY`.
    windows: Vec<(Ident<'a>, WindowSpec<'a>)>,
    /// An `OVER` in what is being parsed names a window.
    window_names_used: bool,
    /// Warnings of the table definition being parsed.
    ddl_warnings: Vec<(u16, &'static str)>,
}

/// `NAMES charset [COLLATE collation]` among other assignments of one `SET`.
fn names_assignments<'a>(
    charset: Cow<'a, str>,
    collation: Option<Cow<'a, str>>,
    span: Span,
) -> Vec<SetAssignment<'a>> {
    let item = |name: &'static str, value: Cow<'a, str>| SetAssignment {
        target: SetAssignmentTarget::SysVar {
            name: Cow::Borrowed(name),
            scope: SetScope::Session,
        },
        value: if value.eq_ignore_ascii_case("DEFAULT") {
            SetAssignmentValue::Default
        } else {
            SetAssignmentValue::Ident(value)
        },
        span,
    };
    let mut out = vec![
        item("character_set_client", charset.clone()),
        item("character_set_results", charset.clone()),
        item("character_set_connection", charset),
    ];
    out.extend(collation.map(|c| item("collation_connection", c)));
    out
}

impl<'a> Parser<'a> {
    /// A parser for SQL kept in the catalog, whose meaning does not depend on the session.
    fn stored(sql: &'a str, config: &SessionConfig) -> Result<Self, SqlError> {
        Self::with_modes(sql, config, false, false)
    }

    fn new(sql: &'a str, config: &SessionConfig) -> Result<Self, SqlError> {
        Self::with_modes(sql, config, config.ansi_quotes, config.pipes_as_concat)
    }

    fn with_modes(
        sql: &'a str,
        config: &SessionConfig,
        ansi_quotes: bool,
        pipes_as_concat: bool,
    ) -> Result<Self, SqlError> {
        let mut lexer = Lexer::new(sql, config.no_backslash_escapes).with_ansi_quotes(ansi_quotes);
        let current = lexer.next_token()?;
        Ok(Self {
            into_allowed: false,
            pending_ctes: None,
            real_as_float: config.has_mode(crate::session::sysvars::MODE_REAL_AS_FLOAT),
            windows: Vec::new(),
            window_names_used: false,
            ddl_warnings: Vec::new(),
            current_exec_comment: lexer.exec_comment_offset(),
            last_token_exec_comment: None,
            lexer,
            current,
            peeked: None,
            last_token_end: 0,
            max_nesting: config.max_nesting,
            query_depth: 0,
            depth: 0,
            height: 0,
            peak: 0,
            in_join_parens: false,
            next_placeholder: 0,
            pipes_as_concat,
            concat_chains: Vec::new(),
            joined_literal: None,
        })
    }

    fn advance(&mut self) -> Result<Token<'a>, SqlError> {
        self.last_token_end = self.current.span.end;
        self.last_token_exec_comment = self.current_exec_comment;
        let next = match self.peeked.take() {
            Some(tok) => tok,
            None => self.lexer.next_token()?,
        };
        self.current_exec_comment = self.lexer.exec_comment_offset();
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
            TokenKind::DecLit(s) => format!("'{s}'"),
            TokenKind::StrLit(_) => "string literal".to_string(),
            TokenKind::HexLit(_) => "hex literal".to_string(),
            TokenKind::BitLit(_, _) => "bit literal".to_string(),
            TokenKind::LParen => "'('".to_string(),
            TokenKind::RParen => "')'".to_string(),
            TokenKind::Comma => "','".to_string(),
            TokenKind::Semicolon => "';'".to_string(),
            TokenKind::Eq => "'='".to_string(),
            TokenKind::NullSafeEq => "'<=>'".to_string(),
            TokenKind::Neq => "'!='".to_string(),
            TokenKind::Lt => "'<'".to_string(),
            TokenKind::LtEq => "'<='".to_string(),
            TokenKind::Gt => "'>'".to_string(),
            TokenKind::GtEq => "'>='".to_string(),
            TokenKind::Arrow => "'->'".to_string(),
            TokenKind::ArrowGt => "'->>'".to_string(),
            TokenKind::Plus => "'+'".to_string(),
            TokenKind::Minus => "'-'".to_string(),
            TokenKind::Star => "'*'".to_string(),
            TokenKind::Slash => "'/'".to_string(),
            TokenKind::Percent => "'%'".to_string(),
            TokenKind::Question => "'?'".to_string(),
            TokenKind::AtAt => "'@@'".to_string(),
            // Stage 7:
            TokenKind::At => "'@'".to_string(),
            TokenKind::Dot => "'.'".to_string(),
            TokenKind::ColonEq => "':='".to_string(),
            TokenKind::AndAnd => "'&&'".to_string(),
            TokenKind::PipePipe => "'||'".to_string(),
            TokenKind::Amp => "'&'".to_string(),
            TokenKind::Pipe => "'|'".to_string(),
            TokenKind::Caret => "'^'".to_string(),
            TokenKind::Tilde => "'~'".to_string(),
            TokenKind::Bang => "'!'".to_string(),
            TokenKind::Shl => "'<<'".to_string(),
            TokenKind::Shr => "'>>'".to_string(),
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
                if name.contains('\0') {
                    return Err(SqlError::syntax(
                        "Identifier must not contain NUL byte",
                        Some(tok.span),
                    ));
                }
                Ok(Ident {
                    name,
                    quoted: true,
                    span: tok.span,
                })
            }
            _ => Err(self.unexpected_token("identifier")),
        }
    }

    fn parse_qualified_table(&mut self) -> Result<QualifiedTable<'a>, SqlError> {
        let first = self.parse_ident()?;
        if matches!(self.current.kind, TokenKind::Dot) {
            self.advance()?;
            let table = self.parse_ident()?;
            Ok(QualifiedTable {
                schema: Some(first),
                table,
            })
        } else {
            Ok(QualifiedTable::unqualified(first))
        }
    }

    fn parse_optional_like_pattern(&mut self) -> Result<Option<Cow<'a, str>>, SqlError> {
        if self.consume_kw("LIKE")? {
            let tok =
                self.expect_kind("LIKE pattern string", |k| matches!(k, TokenKind::StrLit(_)))?;
            let TokenKind::StrLit(s) = tok.kind else {
                unreachable!();
            };
            Ok(Some(s))
        } else {
            Ok(None)
        }
    }

    fn try_parse_optional_alias(&mut self) -> Result<Option<Ident<'a>>, SqlError> {
        if self.consume_kw("AS")? {
            return self.parse_ident().map(Some);
        }
        match &self.current.kind {
            // `WINDOW` begins the clause, as in MySQL where the word is reserved.
            TokenKind::Word(w) if !is_reserved_keyword(w) && !w.eq_ignore_ascii_case("WINDOW") => {
                self.parse_ident().map(Some)
            }
            TokenKind::QuotedIdent(_) => self.parse_ident().map(Some),
            _ => Ok(None),
        }
    }

    /// The name of a column of a result, which may also be written as a string.
    fn try_parse_column_alias(&mut self) -> Result<Option<Ident<'a>>, SqlError> {
        let after_as = self.consume_kw("AS")?;
        if let TokenKind::StrLit(name) = &self.current.kind {
            let alias = Ident {
                name: name.clone(),
                quoted: true,
                span: self.current.span,
            };
            self.advance()?;
            return Ok(Some(alias));
        }
        if after_as {
            return self.parse_ident().map(Some);
        }
        self.try_parse_optional_alias()
    }

    fn parse_stmt(&mut self) -> Result<Statement<'a>, SqlError> {
        match self.current.kind {
            TokenKind::Word(w) if w.eq_ignore_ascii_case("WITH") => self.parse_with_statement(),
            TokenKind::Word(w) if self.word_starts_query(w) => self.parse_query_statement(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("PREPARE") => self.parse_prepare(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("EXECUTE") => self.parse_execute(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DEALLOCATE") => {
                self.advance()?;
                self.parse_deallocate()
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DO") => self.parse_do(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("CALL") => self.parse_call(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("HANDLER") => {
                Err(self.unsupported_statement("HANDLER", self.current.span))
            }
            TokenKind::LParen => match self.parse_query_body()? {
                QueryBody::Select(s) => Ok(Statement::Select(s)),
                QueryBody::Union(u) => Ok(Statement::Union(u)),
            },
            TokenKind::Word(w)
                if w.eq_ignore_ascii_case("EXPLAIN")
                    || w.eq_ignore_ascii_case("DESCRIBE")
                    || w.eq_ignore_ascii_case("DESC") =>
            {
                self.parse_explain_or_describe()
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("TRUNCATE") => {
                self.advance()?;
                let _ = self.consume_kw("TABLE")?;
                let table = self.parse_qualified_table()?;
                Ok(Statement::TruncateTable { table })
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("CREATE") => self.parse_create(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("ALTER") => self.parse_alter(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("RENAME") => self.parse_rename_tables(),
            TokenKind::Word(w)
                if ["CHECK", "OPTIMIZE", "REPAIR", "CHECKSUM"]
                    .iter()
                    .any(|kw| w.eq_ignore_ascii_case(kw)) =>
            {
                self.parse_table_maintenance()
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DROP") => self.parse_drop(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("INSERT") => self
                .parse_insert(InsertMode::Normal)
                .map(|s| Statement::Insert(Box::new(s))),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("REPLACE") => self
                .parse_insert(InsertMode::Replace)
                .map(|s| Statement::Insert(Box::new(s))),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("UPDATE") => self.parse_update(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DELETE") => self.parse_delete(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SET") => {
                self.parse_set().map(Statement::Set)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SHOW") => self.parse_show(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("USE") => self.parse_use(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("BEGIN") => self.parse_begin(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("START") => self.parse_start_transaction(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("STOP") => {
                self.advance()?;
                self.expect_kw("REPLICA")?;
                Ok(Statement::StopReplica)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SHUTDOWN") => {
                self.advance()?;
                Ok(Statement::Shutdown)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("PROMOTE") => {
                self.advance()?;
                self.expect_kw("REPLICA")?;
                Ok(Statement::PromoteReplica)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("COMMIT") => self.parse_commit(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("ROLLBACK") => self.parse_rollback(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SAVEPOINT") => self.parse_savepoint(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("RELEASE") => {
                self.parse_release_savepoint()
            }
            // Stage 7: account management, grants, and query cancellation.
            TokenKind::Word(w) if w.eq_ignore_ascii_case("GRANT") => self.parse_grant(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("REVOKE") => self.parse_revoke(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("KILL") => self.parse_kill(),
            // Block R2: online hot backup (`BACKUP DATABASE TO '<dir>'`; contextual keyword).
            TokenKind::Word(w) if w.eq_ignore_ascii_case("BACKUP") => self.parse_backup(),
            // Block N1: `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE ...` and `RESET PERSIST`.
            TokenKind::Word(w) if w.eq_ignore_ascii_case("LOAD") => self.parse_load_data(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("RESET") => self.parse_reset_persist(),
            // Block Q2: table statistics refresh (`ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE ...`).
            TokenKind::Word(w) if w.eq_ignore_ascii_case("ANALYZE") => self.parse_analyze_table(),
            // Block T: LOCK / UNLOCK TABLES and comment-only / empty input handling.
            TokenKind::Word(w) if w.eq_ignore_ascii_case("LOCK") => self.parse_lock_tables(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("UNLOCK") => self.parse_unlock_tables(),
            TokenKind::Eof => {
                if self.lexer.saw_comment() {
                    Ok(Statement::EmptyComment)
                } else {
                    Err(SqlError::empty_query(Some(self.current.span)))
                }
            }
            TokenKind::Semicolon => {
                if self.lexer.saw_comment() {
                    Ok(Statement::EmptyComment)
                } else if matches!(self.peek()?.kind, TokenKind::Eof) {
                    Err(SqlError::empty_query(Some(self.current.span)))
                } else {
                    Err(self.unexpected_token("SQL statement"))
                }
            }
            _ => Err(self.unexpected_token(
                "SQL statement (SELECT, WITH, EXPLAIN, DESCRIBE, CREATE, ALTER, DROP, TRUNCATE, GRANT, REVOKE, INSERT, REPLACE, UPDATE, DELETE, SET, SHOW, USE, KILL, LOCK TABLES, UNLOCK TABLES, BEGIN, START TRANSACTION, COMMIT, ROLLBACK, SAVEPOINT, RELEASE SAVEPOINT)",
            )),
        }
    }

    fn parse_explain_or_describe(&mut self) -> Result<Statement<'a>, SqlError> {
        self.advance()?;
        let analyze = if self.is_kw("ANALYZE") && !matches!(self.peek()?.kind, TokenKind::Dot) {
            self.advance()?;
            true
        } else {
            false
        };
        let explicit_format =
            if self.is_kw("FORMAT") && (analyze || matches!(self.peek()?.kind, TokenKind::Eq)) {
                self.advance()?;
                self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
                let fmt_ident = self.parse_ident()?;
                let fmt_name = fmt_ident.name.as_ref();
                let parsed_fmt = if fmt_name.eq_ignore_ascii_case("TRADITIONAL") {
                    ExplainFormat::Traditional
                } else if fmt_name.eq_ignore_ascii_case("TREE") {
                    ExplainFormat::Tree
                } else if fmt_name.eq_ignore_ascii_case("JSON") {
                    ExplainFormat::Json
                } else {
                    return Err(SqlError::unknown_explain_format(
                        fmt_name,
                        Some(fmt_ident.span),
                    ));
                };
                Some((parsed_fmt, fmt_ident.span))
            } else {
                None
            };
        let format = if analyze {
            match explicit_format {
                Some((ExplainFormat::Json, sp)) => {
                    return Err(SqlError::unsupported(
                        "EXPLAIN ANALYZE with JSON format",
                        Some(sp),
                    ));
                }
                Some((ExplainFormat::Traditional, sp)) => {
                    return Err(SqlError::unsupported(
                        "EXPLAIN ANALYZE with TRADITIONAL format",
                        Some(sp),
                    ));
                }
                None | Some((ExplainFormat::Tree, _)) => ExplainFormat::Tree,
            }
        } else {
            explicit_format.map_or(ExplainFormat::Traditional, |(f, _)| f)
        };
        if let Some(explained) = self.parse_explain_dml(ExplainOptions {
            analyze,
            format,
            dml: None,
        })? {
            Ok(explained)
        } else if analyze
            || explicit_format.is_some()
            || self.at_query_start()
            || matches!(self.current.kind, TokenKind::LParen)
        {
            let q = self.parse_query_body()?;
            Ok(Statement::Explain {
                options: ExplainOptions {
                    analyze,
                    format,
                    dml: None,
                },
                body: Box::new(q),
            })
        } else if self.consume_kw("FOR")? {
            self.expect_kw("CONNECTION")?;
            Err(self.unsupported_statement("EXPLAIN FOR CONNECTION", self.current.span))
        } else {
            let table = self.parse_qualified_table()?;
            // A column name or a pattern may follow.
            let like = match &self.current.kind {
                TokenKind::StrLit(_) => {
                    let TokenKind::StrLit(pattern) = self.advance()?.kind else {
                        unreachable!();
                    };
                    Some(pattern)
                }
                TokenKind::Eof | TokenKind::Semicolon => None,
                _ => Some(self.parse_ident()?.name),
            };
            Ok(Statement::DescribeTable {
                table,
                full: false,
                like,
            })
        }
    }

    fn parse_create(&mut self) -> Result<Statement<'a>, SqlError> {
        let start_span = self.expect_kw("CREATE")?;
        if self.consume_kw("DATABASE")? || self.consume_kw("SCHEMA")? {
            let if_not_exists = if self.consume_kw("IF")? {
                self.expect_kw("NOT")?;
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let name = self.parse_ident()?;
            let mut db_collation: Option<(Collation, String, Span)> = None;
            let mut db_charset: Option<(String, Span)> = None;
            // Accept optional `[DEFAULT] CHARACTER SET / CHARSET [=] utf8mb4|binary` and `[DEFAULT] COLLATE [=] ...`
            loop {
                let had_default = self.consume_kw("DEFAULT")?;
                if self.consume_kw("CHARACTER")? {
                    self.expect_kw("SET")?;
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                    if !is_database_charset(&cs) {
                        return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
                    }
                    db_charset = Some((cs.to_ascii_lowercase(), cs_span));
                } else if self.consume_kw("CHARSET")? {
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                    if !is_database_charset(&cs) {
                        return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
                    }
                    db_charset = Some((cs.to_ascii_lowercase(), cs_span));
                } else if self.consume_kw("COLLATE")? {
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (coll_name, coll_span) = self.parse_word_or_str("collation name")?;
                    let Some(coll) = Collation::from_name(&coll_name) else {
                        return Err(SqlError::unknown_collation(&coll_name, Some(coll_span)));
                    };
                    db_collation = Some((coll, coll_name.into_owned(), coll_span));
                } else if self.consume_encryption_option()? {
                } else if had_default {
                    return Err(self.unexpected_token("CHARACTER SET, CHARSET, or COLLATE"));
                } else {
                    break;
                }
            }
            if let (Some((cs, _)), Some((coll, coll_name, coll_span))) =
                (&db_charset, &db_collation)
            {
                let norm = if cs.starts_with("utf8") {
                    "utf8mb4"
                } else {
                    cs.as_str()
                };
                if coll.charset_name() != norm {
                    return Err(SqlError::collation_charset_mismatch(
                        coll_name,
                        cs,
                        Some(*coll_span),
                    ));
                }
            }
            let final_collation = db_collation.map(|(c, _, _)| c).or_else(|| {
                if db_charset.as_ref().map(|(s, _)| s.as_str()) == Some("binary") {
                    Some(Collation::Binary)
                } else {
                    None
                }
            });
            Ok(Statement::CreateDatabase {
                if_not_exists,
                name,
                collation: final_collation,
            })
        } else if self.is_kw("TABLE") || self.is_kw("TEMPORARY") {
            self.parse_create_table_body()
                .map(|s| Statement::CreateTable(Box::new(s)))
        } else if self.is_kw("TRIGGER") {
            self.parse_create_trigger_body(None, start_span)
                .map(|t| Statement::CreateTrigger(Box::new(t)))
        } else if self.is_kw("DEFINER") {
            let definer = self.parse_optional_definer()?;
            if self.is_kw("TRIGGER") {
                self.parse_create_trigger_body(definer, start_span)
                    .map(|t| Statement::CreateTrigger(Box::new(t)))
            } else if self.is_kw("SQL") || self.is_kw("VIEW") {
                self.parse_create_view_body(false, start_span)
                    .map(|v| Statement::CreateView(Box::new(v)))
            } else if let Some(err) = self.stored_program_error() {
                Err(err)
            } else {
                Err(self.unexpected_token("TRIGGER or VIEW"))
            }
        } else if self.is_kw("OR")
            || self.is_kw("ALGORITHM")
            || self.is_kw("SQL")
            || self.is_kw("VIEW")
        {
            let or_replace = if self.consume_kw("OR")? {
                self.expect_kw("REPLACE")?;
                true
            } else {
                false
            };
            self.parse_create_view_body(or_replace, start_span)
                .map(|v| Statement::CreateView(Box::new(v)))
        } else if self.is_kw("UNIQUE") || self.is_kw("FULLTEXT") || self.is_kw("INDEX") {
            self.parse_create_index_body()
                .map(|index| Statement::CreateIndex(Box::new(index)))
        } else if self.is_kw("USER") {
            // Stage 7:
            self.parse_create_user_body()
        } else if let Some(err) = self.stored_program_error() {
            Err(err)
        } else {
            Err(self.unexpected_token(
                "DATABASE, SCHEMA, TABLE, VIEW, OR REPLACE VIEW, TRIGGER, UNIQUE, FULLTEXT, INDEX, or USER",
            ))
        }
    }

    fn parse_optional_definer(&mut self) -> Result<Option<TriggerDefiner<'a>>, SqlError> {
        if !self.consume_kw("DEFINER")? {
            return Ok(None);
        }
        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
        if self.consume_kw("CURRENT_USER")? {
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok(Some(TriggerDefiner::CurrentUser))
        } else {
            let user = self.parse_user_spec()?;
            Ok(Some(TriggerDefiner::User(user)))
        }
    }

    fn parse_create_trigger_body(
        &mut self,
        definer: Option<TriggerDefiner<'a>>,
        start_span: Span,
    ) -> Result<CreateTriggerStmt<'a>, SqlError> {
        self.expect_kw("TRIGGER")?;
        let if_not_exists = if self.consume_kw("IF")? {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let name = self.parse_qualified_table()?;
        let timing = if self.consume_kw("BEFORE")? {
            TriggerTiming::Before
        } else if self.consume_kw("AFTER")? {
            TriggerTiming::After
        } else {
            return Err(self.unexpected_token("BEFORE or AFTER"));
        };
        let event = if self.consume_kw("INSERT")? {
            TriggerEvent::Insert
        } else if self.consume_kw("UPDATE")? {
            TriggerEvent::Update
        } else if self.consume_kw("DELETE")? {
            TriggerEvent::Delete
        } else {
            return Err(self.unexpected_token("INSERT, UPDATE, or DELETE"));
        };
        self.expect_kw("ON")?;
        let table = self.parse_qualified_table()?;
        self.expect_kw("FOR")?;
        self.expect_kw("EACH")?;
        self.expect_kw("ROW")?;
        let order = if self.consume_kw("FOLLOWS")? {
            Some(TriggerOrder::Follows(self.parse_ident()?))
        } else if self.consume_kw("PRECEDES")? {
            Some(TriggerOrder::Precedes(self.parse_ident()?))
        } else {
            None
        };
        let (body, body_sql) = self.parse_trigger_body()?;
        Ok(CreateTriggerStmt {
            definer,
            if_not_exists,
            name,
            timing,
            event,
            table,
            order,
            body,
            body_sql,
            span: start_span,
        })
    }

    fn parse_trigger_body(&mut self) -> Result<(Vec<TriggerStmt<'a>>, Cow<'a, str>), SqlError> {
        let body_start = self.current.span.start;
        let opening_comment = self.current_exec_comment;
        let stmts = if self.is_kw("BEGIN") && !matches!(self.peek()?.kind, TokenKind::Semicolon) {
            self.advance()?;
            let mut body = Vec::new();
            while !self.is_kw("END") {
                if matches!(self.current.kind, TokenKind::Eof) {
                    return Err(self.unexpected_token("END"));
                }
                let s = self.parse_trigger_stmt()?;
                body.push(s);
                self.expect_kind("';'", |k| matches!(k, TokenKind::Semicolon))?;
            }
            self.expect_kw("END")?;
            body
        } else {
            vec![self.parse_trigger_stmt()?]
        };
        let body = self.lexer.source()[body_start..self.last_token_end].trim();
        let closing_comment = self.last_token_exec_comment;
        let body_sql = if opening_comment == closing_comment {
            Cow::Borrowed(body)
        } else {
            // Keep clipped executable comments balanced when the body is parsed again.
            let prefix = if opening_comment.is_some() {
                "/*! "
            } else {
                ""
            };
            let suffix = if closing_comment.is_some() { " */" } else { "" };
            Cow::Owned(format!("{prefix}{body}{suffix}"))
        };
        if !body_sql.contains("/*!") {
            return Ok((stmts, body_sql));
        }
        // Store the executed token stream so a logical dump needs no version directives.
        let mut lexer = Lexer::new(&body_sql, self.lexer.no_backslash_escapes());
        let mut sql = String::new();
        let mut prev_end = 0;
        loop {
            let token = lexer.next_token()?;
            if matches!(token.kind, TokenKind::Eof) {
                break;
            }
            if !sql.is_empty() && token.span.start != prev_end {
                sql.push(' ');
            }
            sql.push_str(&body_sql[token.span.start..token.span.end]);
            prev_end = token.span.end;
        }
        Ok((stmts, Cow::Owned(sql)))
    }

    /// Only dispatches, so that the frames of nested `IF`s stay small.
    fn parse_trigger_stmt(&mut self) -> Result<TriggerStmt<'a>, SqlError> {
        let sp = self.current.span;
        if self.consume_kw("IF")? {
            self.parse_trigger_if(sp)
        } else {
            self.parse_simple_trigger_stmt()
        }
    }

    /// The statements of one branch of an `IF`.
    fn parse_trigger_branch(&mut self, what: &str) -> Result<Vec<TriggerStmt<'a>>, SqlError> {
        let mut stmts = Vec::new();
        while !self.is_kw("ELSEIF") && !self.is_kw("ELSE") && !self.is_kw("END") {
            if matches!(self.current.kind, TokenKind::Eof) {
                return Err(self.unexpected_token("END IF"));
            }
            stmts.push(self.parse_trigger_stmt()?);
            self.expect_kind("';'", |k| matches!(k, TokenKind::Semicolon))?;
        }
        if stmts.is_empty() {
            return Err(self.unexpected_token(what));
        }
        Ok(stmts)
    }

    fn parse_trigger_if(&mut self, sp: Span) -> Result<TriggerStmt<'a>, SqlError> {
        if self.depth >= self.max_nesting {
            return Err(SqlError::limit_exceeded(
                format!("IF nesting exceeds maximum depth of {}", self.max_nesting),
                Some(sp),
            ));
        }
        self.enter_nesting(sp)?;
        let mut branches = Vec::new();
        loop {
            let cond = self.parse_expr()?;
            self.expect_kw("THEN")?;
            let what = if branches.is_empty() {
                "statement inside IF branch"
            } else {
                "statement inside ELSEIF branch"
            };
            branches.push((cond, self.parse_trigger_branch(what)?));
            if !self.consume_kw("ELSEIF")? {
                break;
            }
        }
        let else_body = if self.consume_kw("ELSE")? {
            self.parse_trigger_branch("statement inside ELSE branch")?
        } else {
            Vec::new()
        };
        self.expect_kw("END")?;
        self.expect_kw("IF")?;
        self.leave_nesting();
        Ok(TriggerStmt::If {
            branches,
            else_body,
            span: sp,
        })
    }

    fn parse_simple_trigger_stmt(&mut self) -> Result<TriggerStmt<'a>, SqlError> {
        let sp = self.current.span;
        if self.is_kw("CREATE")
            || self.is_kw("DROP")
            || self.is_kw("ALTER")
            || self.is_kw("TRUNCATE")
            || self.is_kw("RENAME")
            || self.is_kw("BEGIN")
            || self.is_kw("START")
            || self.is_kw("COMMIT")
            || self.is_kw("ROLLBACK")
            || self.is_kw("SAVEPOINT")
            || self.is_kw("RELEASE")
            || self.is_kw("LOCK")
            || self.is_kw("UNLOCK")
            || self.is_kw("USE")
        {
            return Err(SqlError::commit_not_allowed_in_trigger(Some(sp)));
        }
        if self.consume_kw("SET")? {
            if self.is_kw("GLOBAL")
                || self.is_kw("SESSION")
                || self.is_kw("LOCAL")
                || self.is_kw("TRANSACTION")
                || matches!(self.current.kind, TokenKind::AtAt)
            {
                return Err(SqlError::commit_not_allowed_in_trigger(Some(sp)));
            }
            let mut items = Vec::new();
            loop {
                let item_sp = self.current.span;
                if matches!(self.current.kind, TokenKind::At) {
                    let (name, _) = self.parse_user_var_name()?;
                    self.expect_kind("'=' or ':='", |k| {
                        matches!(k, TokenKind::Eq | TokenKind::ColonEq)
                    })?;
                    let value = self.parse_expr()?;
                    items.push(TriggerSetTarget::UserVar {
                        name,
                        value,
                        span: item_sp,
                    });
                } else if self.consume_kw("NEW")? {
                    self.expect_kind("'.'", |k| matches!(k, TokenKind::Dot))?;
                    let column = self.parse_ident()?;
                    self.expect_kind("'=' or ':='", |k| {
                        matches!(k, TokenKind::Eq | TokenKind::ColonEq)
                    })?;
                    let value = self.parse_expr()?;
                    items.push(TriggerSetTarget::New {
                        column,
                        value,
                        span: item_sp,
                    });
                } else if self.consume_kw("OLD")? {
                    self.expect_kind("'.'", |k| matches!(k, TokenKind::Dot))?;
                    let column = self.parse_ident()?;
                    self.expect_kind("'=' or ':='", |k| {
                        matches!(k, TokenKind::Eq | TokenKind::ColonEq)
                    })?;
                    let _ = self.parse_expr()?;
                    items.push(TriggerSetTarget::Old {
                        column,
                        span: item_sp,
                    });
                } else {
                    return Err(SqlError::commit_not_allowed_in_trigger(Some(item_sp)));
                }
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            return Ok(TriggerStmt::Set(items));
        }
        if self.consume_kw("SIGNAL")? {
            self.expect_kw("SQLSTATE")?;
            let _ = self.consume_kw("VALUE")?;
            let state_tok = self.advance()?;
            let raw_state = match state_tok.kind {
                TokenKind::StrLit(s) => s.into_owned(),
                _ => {
                    return Err(SqlError::syntax(
                        "Expected 5-character SQLSTATE string literal",
                        Some(state_tok.span),
                    ));
                }
            };
            let upper = raw_state.to_ascii_uppercase();
            if upper.len() != 5
                || !upper.bytes().all(|b| b.is_ascii_alphanumeric())
                || upper.starts_with("00")
            {
                return Err(SqlError::bad_sqlstate(&raw_state, Some(state_tok.span)));
            }
            let mut message_text = None;
            let mut mysql_errno = None;
            if self.consume_kw("SET")? {
                loop {
                    if self.consume_kw("MESSAGE_TEXT")? {
                        if message_text.is_some() {
                            return Err(SqlError::syntax(
                                "Duplicate condition information item 'MESSAGE_TEXT'",
                                Some(self.current.span),
                            ));
                        }
                        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
                        message_text = Some(self.parse_expr()?);
                    } else if self.consume_kw("MYSQL_ERRNO")? {
                        if mysql_errno.is_some() {
                            return Err(SqlError::syntax(
                                "Duplicate condition information item 'MYSQL_ERRNO'",
                                Some(self.current.span),
                            ));
                        }
                        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
                        mysql_errno = Some(self.parse_expr()?);
                    } else {
                        return Err(self.unexpected_token("MESSAGE_TEXT or MYSQL_ERRNO"));
                    }
                    if matches!(self.current.kind, TokenKind::Comma) {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
            }
            return Ok(TriggerStmt::Signal {
                sqlstate: Cow::Owned(upper),
                message_text,
                mysql_errno,
                span: sp,
            });
        }
        if self.is_kw("INSERT") {
            return Ok(TriggerStmt::Dml(Box::new(Statement::Insert(Box::new(
                self.parse_insert(InsertMode::Normal)?,
            )))));
        }
        if self.is_kw("REPLACE") {
            return Ok(TriggerStmt::Dml(Box::new(Statement::Insert(Box::new(
                self.parse_insert(InsertMode::Replace)?,
            )))));
        }
        if self.is_kw("UPDATE") {
            return Ok(TriggerStmt::Dml(Box::new(self.parse_update()?)));
        }
        if self.is_kw("DELETE") {
            return Ok(TriggerStmt::Dml(Box::new(self.parse_delete()?)));
        }
        Err(self.unexpected_token(
            "trigger body statement (SET, IF, SIGNAL, INSERT, REPLACE, UPDATE, or DELETE)",
        ))
    }

    fn parse_create_view_body(
        &mut self,
        or_replace: bool,
        start_span: Span,
    ) -> Result<CreateViewStmt<'a>, SqlError> {
        let temptable = if self.consume_kw("ALGORITHM")? {
            self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
            if self.consume_kw("TEMPTABLE")? {
                true
            } else if self.consume_kw("UNDEFINED")? || self.consume_kw("MERGE")? {
                false
            } else {
                return Err(self.unexpected_token("UNDEFINED, MERGE, or TEMPTABLE"));
            }
        } else {
            false
        };
        if self.consume_kw("DEFINER")? {
            self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
            if self.consume_kw("CURRENT_USER")? {
                if matches!(self.current.kind, TokenKind::LParen) {
                    self.advance()?;
                    self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                }
            } else {
                let _ = self.parse_user_spec()?;
            }
        }
        let mut invoker = false;
        if self.consume_kw("SQL")? {
            self.expect_kw("SECURITY")?;
            invoker = self.consume_kw("INVOKER")?;
            if !invoker && !self.consume_kw("DEFINER")? {
                return Err(self.unexpected_token("DEFINER or INVOKER"));
            }
        }
        if let Some(err) = self.stored_program_error() {
            return Err(err);
        }
        self.expect_kw("VIEW")?;
        let name = self.parse_qualified_table()?;
        let columns = if matches!(self.current.kind, TokenKind::LParen) {
            self.parse_ident_list_parens()?
        } else {
            Vec::new()
        };
        self.expect_kw("AS")?;
        let query_start = self.current.span.start;
        let started_in_exec_comment = self.lexer.in_exec_comment();
        let placeholders_before = self.next_placeholder;
        let query = self.parse_query_body()?;
        if self.next_placeholder > placeholders_before {
            return Err(SqlError::view_select_variable(Some(start_span)));
        }
        let query_end = if started_in_exec_comment {
            self.last_token_end
        } else {
            self.current.span.start
        };
        let definition_sql = match self.stored_text(query_start, query_end) {
            Cow::Borrowed(text) => Cow::Borrowed(text.trim().trim_end_matches(';').trim()),
            Cow::Owned(text) => Cow::Owned(text.trim().trim_end_matches(';').trim().to_owned()),
        };
        let check_option = if self.consume_kw("WITH")? {
            let opt = if self.consume_kw("LOCAL")? {
                ViewCheckOption::Local
            } else {
                let _ = self.consume_kw("CASCADED")?;
                ViewCheckOption::Cascaded
            };
            self.expect_kw("CHECK")?;
            self.expect_kw("OPTION")?;
            opt
        } else {
            ViewCheckOption::None
        };
        Ok(CreateViewStmt {
            or_replace,
            name,
            columns,
            query,
            definition_sql,
            check_option,
            temptable,
            invoker,
            must_exist: false,
            span: start_span,
        })
    }

    fn parse_rename_tables(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("RENAME")?;
        self.expect_kw("TABLE")?;
        let mut pairs = Vec::with_capacity(2);
        loop {
            let old_name = self.parse_qualified_table()?;
            self.expect_kw("TO")?;
            let new_name = self.parse_qualified_table()?;
            pairs.push((old_name, new_name));
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        Ok(Statement::RenameTables(pairs))
    }

    fn stored_program_error(&self) -> Option<SqlError> {
        ["TRIGGER", "PROCEDURE", "FUNCTION", "EVENT"]
            .into_iter()
            .find(|kind| self.is_kw(kind))
            .map(|kind| {
                SqlError::unsupported(
                    format!("Stored routines and events are not supported ({kind})"),
                    Some(self.current.span),
                )
            })
    }

    fn parse_drop(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("DROP")?;
        if self.is_kw("PREPARE") {
            return self.parse_deallocate();
        }
        if let Some(statement) = self.parse_drop_routine()? {
            return Ok(statement);
        }
        if !self.is_kw("TRIGGER")
            && let Some(err) = self.stored_program_error()
        {
            return Err(err);
        }
        if self.consume_kw("DATABASE")? || self.consume_kw("SCHEMA")? {
            let if_exists = if self.consume_kw("IF")? {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let name = self.parse_ident()?;
            return Ok(Statement::DropDatabase { if_exists, name });
        }
        let temporary = self.consume_kw("TEMPORARY")?;
        if temporary && !self.is_kw("TABLE") && !self.is_kw("TABLES") {
            return Err(self.unexpected_token("TABLE"));
        }
        if self.consume_kw("TABLE")? || self.consume_kw("TABLES")? {
            let if_exists = if self.consume_kw("IF")? {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let mut tables = Vec::with_capacity(2);
            loop {
                tables.push(self.parse_qualified_table()?);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            return Ok(Statement::DropTable {
                if_exists,
                temporary,
                tables,
            });
        }
        if self.consume_kw("VIEW")? {
            let if_exists = if self.consume_kw("IF")? {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let mut views = Vec::with_capacity(2);
            loop {
                views.push(self.parse_qualified_table()?);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            return Ok(Statement::DropView { if_exists, views });
        }
        if self.consume_kw("TRIGGER")? {
            let if_exists = if self.consume_kw("IF")? {
                self.expect_kw("EXISTS")?;
                true
            } else {
                false
            };
            let name = self.parse_qualified_table()?;
            return Ok(Statement::DropTrigger { if_exists, name });
        }
        // Stage 7:
        if self.is_kw("USER") {
            return self.parse_drop_user_body();
        }
        self.expect_kw("INDEX")?;
        let name = self.parse_ident()?;
        self.expect_kw("ON")?;
        let table = self.parse_qualified_table()?;
        Ok(Statement::DropIndex(DropIndexStmt { name, table }))
    }

    fn parse_alter(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("ALTER")?;
        if self.is_kw("USER") {
            self.parse_alter_user_body()
        } else if self.is_kw("TABLE") {
            self.parse_alter_table_body()
                .map(|a| Statement::AlterTable(Box::new(a)))
        } else if self.is_kw("VIEW") || self.is_kw("ALGORITHM") {
            let start_span = self.current.span;
            let mut view = self.parse_create_view_body(true, start_span)?;
            view.must_exist = true;
            Ok(Statement::CreateView(Box::new(view)))
        } else if self.consume_kw("DATABASE")? || self.consume_kw("SCHEMA")? {
            let name = if self.is_kw("DEFAULT")
                || self.is_kw("CHARACTER")
                || self.is_kw("CHARSET")
                || self.is_kw("COLLATE")
            {
                None
            } else {
                Some(self.parse_ident()?)
            };
            let mut collation: Option<(Collation, String, Span)> = None;
            let mut charset: Option<String> = None;
            let mut parsed_any = false;
            loop {
                if self.consume_encryption_option()? || self.consume_read_only_option()? {
                    parsed_any = true;
                    continue;
                }
                let had_default = self.consume_kw("DEFAULT")?;
                if self.consume_kw("CHARACTER")? {
                    self.expect_kw("SET")?;
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                    if !is_database_charset(&cs) {
                        return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
                    }
                    charset = Some(cs.to_ascii_lowercase());
                    parsed_any = true;
                } else if self.consume_kw("CHARSET")? {
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                    if !is_database_charset(&cs) {
                        return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
                    }
                    charset = Some(cs.to_ascii_lowercase());
                    parsed_any = true;
                } else if self.consume_kw("COLLATE")? {
                    if matches!(self.current.kind, TokenKind::Eq) {
                        self.advance()?;
                    }
                    let (coll_name, coll_span) = self.parse_word_or_str("collation name")?;
                    let Some(coll) = Collation::from_name(&coll_name) else {
                        return Err(SqlError::unknown_collation(&coll_name, Some(coll_span)));
                    };
                    collation = Some((coll, coll_name.into_owned(), coll_span));
                    parsed_any = true;
                } else if had_default {
                    return Err(self.unexpected_token("CHARACTER SET, CHARSET, or COLLATE"));
                } else {
                    break;
                }
            }
            if !parsed_any {
                return Err(self.unexpected_token("CHARACTER SET, CHARSET, or COLLATE"));
            }
            if let (Some(cs), Some((coll, coll_name, coll_span))) = (&charset, &collation) {
                let norm = if cs.starts_with("utf8") {
                    "utf8mb4"
                } else {
                    cs.as_str()
                };
                if coll.charset_name() != norm {
                    return Err(SqlError::collation_charset_mismatch(
                        coll_name,
                        cs,
                        Some(*coll_span),
                    ));
                }
            }
            let effective = collation.map(|(c, _, _)| c).or_else(|| {
                charset.map(|cs| {
                    if cs == "binary" {
                        Collation::Binary
                    } else {
                        Collation::Utf8mb4Bin
                    }
                })
            });
            Ok(Statement::AlterDatabase {
                name,
                collation: effective,
            })
        } else {
            Err(self.unexpected_token("DATABASE, TABLE, or USER"))
        }
    }

    fn parse_alter_table_body(&mut self) -> Result<AlterTableStmt<'a>, SqlError> {
        self.expect_kw("TABLE")?;
        let table = self.parse_qualified_table()?;
        let mut actions = Vec::new();
        // `ALTER TABLE t` alone changes nothing.
        let empty = matches!(self.current.kind, TokenKind::Eof | TokenKind::Semicolon);
        loop {
            if empty {
                break;
            }
            if self.consume_kw("ADD")? {
                if self.parse_add_column_list(&mut actions)? {
                    if !matches!(self.current.kind, TokenKind::Comma) {
                        break;
                    }
                    self.advance()?;
                    continue;
                }
                self.parse_alter_add(&mut actions)?;
                if !matches!(self.current.kind, TokenKind::Comma) {
                    break;
                }
                self.advance()?;
                continue;
            }
            if let Some(found) = self.parse_alter_option()? {
                actions.extend(found);
                // Table options may follow each other without a comma.
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                    continue;
                }
                if matches!(self.current.kind, TokenKind::Eof | TokenKind::Semicolon) {
                    break;
                }
                continue;
            }
            let action = self.parse_alter_table_action()?;
            let column = match &action {
                AlterTableAction::AddColumn(c)
                | AlterTableAction::ModifyColumn(c)
                | AlterTableAction::ChangeColumn { new_col: c, .. } => Some(c.name.clone()),
                _ => None,
            };
            actions.push(action);
            if let Some(name) = column {
                if self.consume_kw("FIRST")? {
                    actions.push(AlterTableAction::MoveColumn { name, after: None });
                } else if self.consume_kw("AFTER")? {
                    let after = Some(self.parse_ident()?);
                    actions.push(AlterTableAction::MoveColumn { name, after });
                }
            }
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        let warnings = std::mem::take(&mut self.ddl_warnings);
        Ok(AlterTableStmt {
            table,
            actions,
            warnings,
        })
    }

    fn parse_alter_table_action(&mut self) -> Result<AlterTableAction<'a>, SqlError> {
        let action = if self.consume_kw("DROP")? {
            if self.consume_kw("INDEX")? || self.consume_kw("KEY")? {
                let name = self.parse_ident()?;
                AlterTableAction::DropIndex(name)
            } else if self.consume_kw("FOREIGN")? {
                self.expect_kw("KEY")?;
                let name = self.parse_ident()?;
                AlterTableAction::DropForeignKey(name)
            } else if self.consume_kw("CHECK")? {
                let name = self.parse_ident()?;
                AlterTableAction::DropCheck {
                    name,
                    is_generic_constraint: false,
                }
            } else if self.consume_kw("CONSTRAINT")? {
                let name = self.parse_ident()?;
                AlterTableAction::DropCheck {
                    name,
                    is_generic_constraint: true,
                }
            } else if self.is_kw("PRIMARY") {
                let span = self.advance()?.span;
                self.expect_kw("KEY")?;
                AlterTableAction::DropPrimaryKey(span)
            } else {
                let _ = self.consume_kw("COLUMN")?;
                let col = self.parse_ident()?;
                AlterTableAction::DropColumn(col)
            }
        } else if self.consume_kw("ALTER")? {
            let is_check = self.consume_kw("CHECK")?;
            if is_check || self.consume_kw("CONSTRAINT")? {
                let name = self.parse_ident()?;
                let Some(enforced) = self.consume_enforced()? else {
                    return Err(self.unexpected_token("ENFORCED or NOT ENFORCED"));
                };
                AlterTableAction::AlterCheck {
                    name,
                    is_generic_constraint: !is_check,
                    enforced,
                }
            } else {
                self.parse_alter_column_default()?
            }
        } else if self.consume_kw("RENAME")? {
            if self.consume_kw("INDEX")? || self.consume_kw("KEY")? {
                let old = self.parse_ident()?;
                self.expect_kw("TO")?;
                let new = self.parse_ident()?;
                AlterTableAction::RenameIndex { old, new }
            } else if self.consume_kw("COLUMN")? {
                let old_name = self.parse_ident()?;
                self.expect_kw("TO")?;
                let new_name = self.parse_ident()?;
                AlterTableAction::RenameColumn { old_name, new_name }
            } else {
                let _ = self.consume_kw("TO")? || self.consume_kw("AS")?;
                let new_name = self.parse_qualified_table()?;
                AlterTableAction::RenameTable(new_name)
            }
        } else if self.consume_kw("MODIFY")? {
            let _ = self.consume_kw("COLUMN")?;
            let col = self.parse_column_def()?;
            AlterTableAction::ModifyColumn(col)
        } else if self.consume_kw("CHANGE")? {
            let _ = self.consume_kw("COLUMN")?;
            let old_name = self.parse_ident()?;
            let new_col = self.parse_column_def()?;
            AlterTableAction::ChangeColumn { old_name, new_col }
        } else if self.consume_kw("DISABLE")? {
            self.expect_kw("KEYS")?;
            AlterTableAction::DisableKeys
        } else if self.consume_kw("ENABLE")? {
            self.expect_kw("KEYS")?;
            AlterTableAction::EnableKeys
        } else {
            return Err(self.unexpected_token(
                "ADD, DROP, MODIFY, CHANGE, RENAME, ALTER, a table option, or CONVERT TO",
            ));
        };

        Ok(action)
    }

    /// `ENFORCED` or `NOT ENFORCED`, if it comes next.
    fn consume_enforced(&mut self) -> Result<Option<bool>, SqlError> {
        if self.consume_kw("ENFORCED")? {
            return Ok(Some(true));
        }
        if self.is_kw("NOT")
            && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("ENFORCED"))
        {
            self.advance()?;
            self.advance()?;
            return Ok(Some(false));
        }
        Ok(None)
    }

    fn parse_check_constraint(
        &mut self,
        name: Option<Ident<'a>>,
        only_column: Option<Ident<'a>>,
        start_span: Span,
    ) -> Result<CheckConstraintAst<'a>, SqlError> {
        self.expect_kw("CHECK")?;
        let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let expr_start = self.current.span.start;
        self.enter_nesting(open.span)?;
        let expr_res = self.parse_expr();
        self.leave_nesting();
        let expr = expr_res?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        let expr_sql = match self.stored_text(expr_start, close.span.start) {
            Cow::Borrowed(text) => Cow::Borrowed(text.trim()),
            Cow::Owned(text) => Cow::Owned(text.trim().to_owned()),
        };
        // In a column definition a later clause replaces an earlier one, as in MySQL.
        let mut enforced = true;
        while let Some(value) = self.consume_enforced()? {
            enforced = value;
            if only_column.is_none() {
                break;
            }
        }
        Ok(CheckConstraintAst {
            name,
            expr_sql,
            expr,
            enforced,
            only_column,
            span: start_span,
        })
    }

    fn parse_fk_referential_actions(
        &mut self,
    ) -> Result<(OnDeleteAction, OnDeleteAction), SqlError> {
        let mut on_delete = OnDeleteAction::Restrict;
        let mut on_update = OnDeleteAction::Restrict;
        while self.consume_kw("ON")? {
            let is_delete = if self.consume_kw("DELETE")? {
                true
            } else if self.consume_kw("UPDATE")? {
                false
            } else {
                return Err(self.unexpected_token("DELETE or UPDATE"));
            };
            let action = if self.consume_kw("RESTRICT")? {
                OnDeleteAction::Restrict
            } else if self.consume_kw("CASCADE")? {
                OnDeleteAction::Cascade
            } else if self.consume_kw("NO")? {
                self.expect_kw("ACTION")?;
                OnDeleteAction::NoAction
            } else if self.consume_kw("SET")? {
                if self.consume_kw("NULL")? {
                    OnDeleteAction::SetNull
                } else {
                    let span = self.current.span;
                    return Err(SqlError::unsupported(
                        "Unsupported SET referential action; supported: RESTRICT, CASCADE, NO ACTION, SET NULL",
                        Some(span),
                    ));
                }
            } else {
                let span = self.current.span;
                return Err(SqlError::unsupported(
                    "Unsupported referential action; supported: RESTRICT, CASCADE, NO ACTION, SET NULL",
                    Some(span),
                ));
            };
            if is_delete {
                on_delete = action;
            } else {
                on_update = action;
            }
        }
        Ok((on_delete, on_update))
    }

    fn parse_table_foreign_key_after_name(
        &mut self,
        name: Option<Ident<'a>>,
        start_span: Span,
    ) -> Result<ForeignKeyAst<'a>, SqlError> {
        self.expect_kw("FOREIGN")?;
        self.expect_kw("KEY")?;
        // Optional MySQL index name before `(col_list)` when not using CONSTRAINT name.
        if !matches!(self.current.kind, TokenKind::LParen) {
            let _ = self.parse_ident()?;
        }
        let fk_cols = self.parse_ident_list_parens()?;
        self.expect_kw("REFERENCES")?;
        let ref_table = self.parse_qualified_table()?;
        let ref_cols = self.parse_ident_list_parens()?;
        let (on_delete, on_update) = self.parse_fk_referential_actions()?;
        Ok(ForeignKeyAst {
            name,
            columns: fk_cols,
            ref_table,
            ref_columns: ref_cols,
            on_delete,
            on_update,
            span: start_span,
        })
    }

    fn parse_default_literal(&mut self) -> Result<Expr<'a>, SqlError> {
        let start_span = self.current.span;
        if self.consume_kw("NULL")? {
            return Ok(Expr {
                kind: ExprKind::NullLit,
                span: start_span,
            });
        }
        if self.consume_kw("TRUE")? {
            return Ok(Expr {
                kind: ExprKind::BoolLit(true),
                span: start_span,
            });
        }
        if self.consume_kw("FALSE")? {
            return Ok(Expr {
                kind: ExprKind::BoolLit(false),
                span: start_span,
            });
        }
        match self.current.kind {
            TokenKind::Minus => {
                let minus = self.advance()?;
                let (inner, end_span) = match self.current.kind {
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
                        (
                            Expr {
                                kind: ExprKind::IntLit(val),
                                span: tok.span,
                            },
                            tok.span,
                        )
                    }
                    TokenKind::DecLit(_) => {
                        let tok = self.advance()?;
                        let TokenKind::DecLit(raw) = tok.kind else {
                            unreachable!();
                        };
                        (
                            Expr {
                                kind: ExprKind::DecLit(Cow::Borrowed(raw)),
                                span: tok.span,
                            },
                            tok.span,
                        )
                    }
                    _ => return Err(self.unexpected_token("numeric literal")),
                };
                Ok(Expr {
                    kind: ExprKind::UnaryNeg(Box::new(inner)),
                    span: Span::new(
                        minus.span.start,
                        end_span.end,
                        minus.span.line,
                        minus.span.column,
                    ),
                })
            }
            TokenKind::Plus => {
                let plus = self.advance()?;
                let (inner, end_span) = match self.current.kind {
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
                        (
                            Expr {
                                kind: ExprKind::IntLit(val),
                                span: tok.span,
                            },
                            tok.span,
                        )
                    }
                    TokenKind::DecLit(_) => {
                        let tok = self.advance()?;
                        let TokenKind::DecLit(raw) = tok.kind else {
                            unreachable!();
                        };
                        (
                            Expr {
                                kind: ExprKind::DecLit(Cow::Borrowed(raw)),
                                span: tok.span,
                            },
                            tok.span,
                        )
                    }
                    _ => return Err(self.unexpected_token("numeric literal")),
                };
                Ok(Expr {
                    kind: ExprKind::UnaryPos(Box::new(inner)),
                    span: Span::new(
                        plus.span.start,
                        end_span.end,
                        plus.span.line,
                        plus.span.column,
                    ),
                })
            }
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
            TokenKind::DecLit(_) => {
                let tok = self.advance()?;
                let TokenKind::DecLit(raw) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::DecLit(Cow::Borrowed(raw)),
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
            TokenKind::HexLit(_) => {
                let tok = self.advance()?;
                let TokenKind::HexLit(bytes) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::HexLit(bytes),
                    span: tok.span,
                })
            }
            TokenKind::BitLit(_, _) => {
                let tok = self.advance()?;
                let TokenKind::BitLit(value, width) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::BitLit(value, width),
                    span: tok.span,
                })
            }
            _ => Err(self
                .unexpected_token("DEFAULT literal value (NULL, number, boolean, string, or hex)")),
        }
    }

    fn parse_create_index_body(&mut self) -> Result<CreateIndexStmt<'a>, SqlError> {
        let start_span = self.current.span;
        let unique = self.consume_kw("UNIQUE")?;
        let fulltext = self.consume_kw("FULLTEXT")?;
        if unique && fulltext {
            return Err(SqlError::incorrect_usage(
                "UNIQUE",
                "FULLTEXT",
                Some(start_span),
            ));
        }
        if fulltext && self.is_kw("UNIQUE") {
            return Err(SqlError::incorrect_usage(
                "FULLTEXT",
                "UNIQUE",
                Some(self.current.span),
            ));
        }
        self.expect_kw("INDEX")?;
        let name = self.parse_ident()?;
        // `USING` may stand on either side of `ON table`.
        let before = if self.consume_kw("USING")? {
            if self.consume_kw("BTREE")? {
                Some(crate::catalog::IndexAlgorithm::BTree)
            } else {
                self.expect_kw("HASH")?;
                Some(crate::catalog::IndexAlgorithm::Hash)
            }
        } else {
            None
        };
        self.expect_kw("ON")?;
        let table = self.parse_qualified_table()?;
        let mut key = self.parse_key_definition()?;
        key.extra.using = key.extra.using.or(before);
        let mut algorithm = AlterAlgorithm::Default;
        let mut lock = AlterLock::Default;
        while let Some(option) = self.parse_algorithm_or_lock()? {
            match option {
                AlterOption::Algorithm(value) => algorithm = value,
                AlterOption::Lock(value) => lock = value,
                _ => {}
            }
        }
        Ok(CreateIndexStmt {
            name,
            table,
            key_parts: key.key_parts,
            unique,
            extra: key.extra,
            algorithm,
            lock,
            kind: if fulltext {
                IndexKind::Fulltext
            } else {
                IndexKind::BTree
            },
        })
    }

    /// `ENCRYPTION [=] 'N'` of `CREATE DATABASE`; data at rest is never encrypted.
    /// `READ ONLY [=] {0 | DEFAULT}`: no database can be made read only.
    fn consume_read_only_option(&mut self) -> Result<bool, SqlError> {
        if !self.consume_kw("READ")? {
            return Ok(false);
        }
        self.expect_kw("ONLY")?;
        if matches!(self.current.kind, TokenKind::Eq) {
            self.advance()?;
        }
        if self.consume_kw("DEFAULT")? || matches!(self.current.kind, TokenKind::IntLit(0)) {
            if matches!(self.current.kind, TokenKind::IntLit(_)) {
                self.advance()?;
            }
            return Ok(true);
        }
        Err(SqlError::unsupported(
            "READ ONLY databases are not supported",
            Some(self.current.span),
        ))
    }

    fn consume_encryption_option(&mut self) -> Result<bool, SqlError> {
        if !self.consume_kw("ENCRYPTION")? {
            return Ok(false);
        }
        if matches!(self.current.kind, TokenKind::Eq) {
            self.advance()?;
        }
        let (value, span) = self.parse_word_or_str("ENCRYPTION value")?;
        if value.eq_ignore_ascii_case("Y") {
            return Err(SqlError::unsupported(
                "Encryption is not supported",
                Some(span),
            ));
        }
        if !value.eq_ignore_ascii_case("N") {
            return Err(SqlError::new(
                crate::error::ErrorCategory::Unsupported,
                1525,
                "HY000",
                format!("Incorrect argument (should be Y or N) value: '{value}'"),
                Some(span),
            ));
        }
        Ok(true)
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

    fn parse_order_by_clause(&mut self) -> Result<Vec<OrderByItem<'a>>, SqlError> {
        let mut order_by = Vec::new();
        if self.consume_kw("ORDER")? {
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
        Ok(order_by)
    }

    /// `UPDATE` / `DELETE` have no select list, so MySQL reads `ORDER BY 1` as an unknown column.
    fn parse_dml_order_by_clause(&mut self) -> Result<Vec<OrderByItem<'a>>, SqlError> {
        let order_by = self.parse_order_by_clause()?;
        for item in &order_by {
            if let Some(n) = item.expr.positional_literal() {
                return Err(SqlError::unknown_column(
                    &n.to_string(),
                    "order clause",
                    Some(item.expr.span),
                ));
            }
        }
        Ok(order_by)
    }

    fn parse_limit_param(&mut self, label: &str) -> Result<LimitParam, SqlError> {
        if matches!(self.current.kind, TokenKind::Question) {
            let tok = self.advance()?;
            let idx = self.next_placeholder;
            self.next_placeholder += 1;
            Ok(LimitParam::Placeholder(idx, tok.span))
        } else {
            Ok(LimitParam::Lit(self.parse_usize_lit(label)?))
        }
    }

    fn parse_limit_clause(&mut self) -> Result<Option<LimitClause>, SqlError> {
        if self.consume_kw("LIMIT")? {
            let first = self.parse_limit_param("LIMIT")?;
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
                let count = self.parse_limit_param("LIMIT")?;
                Ok(Some(LimitClause {
                    count,
                    offset: first,
                }))
            } else if self.consume_kw("OFFSET")? {
                let offset = self.parse_limit_param("OFFSET")?;
                Ok(Some(LimitClause {
                    count: first,
                    offset,
                }))
            } else {
                Ok(Some(LimitClause {
                    count: first,
                    offset: LimitParam::Lit(0),
                }))
            }
        } else {
            Ok(None)
        }
    }

    fn parse_select_lock_clause(
        &mut self,
        of: &mut Vec<Ident<'a>>,
    ) -> Result<Option<SelectLockClause>, SqlError> {
        if self.is_kw("FOR") {
            let start = self.advance()?.span;
            let (mode, mut end) = if self.is_kw("UPDATE") {
                let s = self.advance()?.span;
                (SelectLockMode::Update, s.end)
            } else if self.is_kw("SHARE") {
                let s = self.advance()?.span;
                (SelectLockMode::Share, s.end)
            } else {
                return Err(self.unexpected_token("UPDATE or SHARE"));
            };
            if self.consume_kw("OF")? {
                loop {
                    let table = self.parse_qualified_table()?;
                    end = table.table.span.end;
                    of.push(table.table);
                    if !matches!(self.current.kind, TokenKind::Comma) {
                        break;
                    }
                    self.advance()?;
                }
            }
            let wait = if self.is_kw("NOWAIT") {
                let s = self.advance()?.span;
                end = s.end;
                SelectLockWait::NoWait
            } else if self.is_kw("SKIP") {
                self.advance()?;
                let locked_span = self.expect_kw("LOCKED")?;
                end = locked_span.end;
                SelectLockWait::SkipLocked
            } else {
                SelectLockWait::Wait
            };
            Ok(Some(SelectLockClause {
                mode,
                wait,
                span: Span::new(start.start, end, start.line, start.column),
            }))
        } else if self.is_kw("LOCK") {
            let start = self.advance()?.span;
            self.expect_kw("IN")?;
            self.expect_kw("SHARE")?;
            let end_span = self.expect_kw("MODE")?;
            Ok(Some(SelectLockClause {
                mode: SelectLockMode::Share,
                wait: SelectLockWait::Wait,
                span: Span::new(start.start, end_span.end, start.line, start.column),
            }))
        } else {
            Ok(None)
        }
    }

    fn parse_with_clause(&mut self) -> Result<Vec<CteDef<'a>>, SqlError> {
        let mut ctes: Vec<CteDef<'a>> = Vec::new();
        if let Some(parsed) = self.pending_ctes.take() {
            return Ok(parsed);
        }
        if !self.consume_kw("WITH")? {
            return Ok(ctes);
        }
        let recursive = self.consume_kw("RECURSIVE")?;
        // A set keeps a long `WITH` list linear.
        let mut names = HashSet::new();
        loop {
            let name = self.parse_ident()?;
            if !names.insert(name.name.to_ascii_lowercase()) {
                return Err(SqlError::non_unique_table_alias(
                    &name.name,
                    Some(name.span),
                ));
            }
            let columns = if matches!(self.current.kind, TokenKind::LParen) {
                let cols = self.parse_ident_list_parens()?;
                for (i, c) in cols.iter().enumerate() {
                    if cols[..i]
                        .iter()
                        .any(|prev| prev.name.eq_ignore_ascii_case(&c.name))
                    {
                        return Err(SqlError::duplicate_column(&c.name, Some(c.span)));
                    }
                }
                cols
            } else {
                Vec::new()
            };
            self.expect_kw("AS")?;
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let query = self.parse_subquery_body(open.span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let span = Span::new(
                name.span.start,
                close.span.end,
                name.span.line,
                name.span.column,
            );
            ctes.push(CteDef {
                name,
                columns,
                query: Box::new(query),
                recursive,
                span,
            });
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        Ok(ctes)
    }

    fn is_set_op_kw(&self) -> bool {
        self.is_kw("UNION") || self.is_kw("INTERSECT") || self.is_kw("EXCEPT")
    }

    fn parse_set_op_quantifier(&mut self) -> Result<bool, SqlError> {
        if self.consume_kw("ALL")? {
            Ok(true)
        } else {
            let _ = self.consume_kw("DISTINCT")?;
            Ok(false)
        }
    }

    fn parse_query_term(&mut self) -> Result<(QueryBody<'a>, bool), SqlError> {
        if matches!(self.current.kind, TokenKind::LParen) {
            let open = self.advance()?;
            self.enter_nesting(open.span)?;
            let inner_res = self.parse_query_body();
            self.leave_nesting();
            let inner_body = inner_res?;
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            Ok((inner_body, true))
        } else if self.is_kw("TABLE") {
            Ok((
                QueryBody::Select(Box::new(self.parse_table_statement()?)),
                false,
            ))
        } else if self.is_kw("VALUES") {
            Ok((self.parse_values_rows()?, false))
        } else {
            Ok((
                QueryBody::Select(Box::new(self.parse_select_core(false)?)),
                false,
            ))
        }
    }

    fn parse_intersect_tail(
        &mut self,
        mut first: QueryBody<'a>,
    ) -> Result<QueryBody<'a>, SqlError> {
        if !self.is_kw("INTERSECT") {
            return Ok(first);
        }
        let mut branches = Vec::new();
        while self.is_kw("INTERSECT") {
            let op_span = self.advance()?.span;
            let all = self.parse_set_op_quantifier()?;
            let (mut rhs, _) = self.parse_query_term()?;
            rhs.mark_set_op_operand();
            branches.push(SetOpBranch {
                op: SetOpKind::Intersect,
                all,
                body: rhs,
                span: op_span,
            });
        }
        first.mark_set_op_operand();
        Ok(QueryBody::Union(Box::new(SetOpQuery {
            ctes: Vec::new(),
            first: Box::new(first),
            branches,
            order_by: Vec::new(),
            limit: None,
            nested: false,
        })))
    }

    fn parse_query_body(&mut self) -> Result<QueryBody<'a>, SqlError> {
        self.framed(0, Self::parse_query_body_parts)
    }

    fn parse_query_body_parts(&mut self) -> Result<QueryBody<'a>, SqlError> {
        let ctes = self.parse_with_clause()?;
        let (first_body, first_parenthesized) = self.parse_query_term()?;

        if !self.is_set_op_kw() {
            let windows = std::mem::take(&mut self.windows);
            let mut tail_order = self.parse_order_by_clause()?;
            self.resolve_order_windows(&mut tail_order, &windows)?;
            let tail_limit = self.parse_limit_clause()?;
            let mut first_body = first_body;
            if let QueryBody::Select(first) = &mut first_body {
                let mut lock_of = Vec::new();
                let lock = self.parse_select_lock_clause(&mut lock_of)?;
                if lock.is_some() || !first_parenthesized {
                    first.lock = lock;
                    first.lock_of = lock_of;
                }
            }
            return Ok(Self::attach_query_tail(
                first_body, ctes, tail_order, tail_limit,
            ));
        }

        self.parse_set_op_continuation(ctes, first_body)
    }

    fn parse_set_op_continuation(
        &mut self,
        ctes: Vec<CteDef<'a>>,
        first: QueryBody<'a>,
    ) -> Result<QueryBody<'a>, SqlError> {
        let mut first_term = self.parse_intersect_tail(first)?;
        let mut branches = Vec::new();
        while self.is_kw("UNION") || self.is_kw("EXCEPT") {
            let op_span = self.current.span;
            let op = if self.consume_kw("UNION")? {
                SetOpKind::Union
            } else {
                self.expect_kw("EXCEPT")?;
                SetOpKind::Except
            };
            let all = self.parse_set_op_quantifier()?;
            let (rhs_raw, _) = self.parse_query_term()?;
            let mut rhs = self.parse_intersect_tail(rhs_raw)?;
            rhs.mark_set_op_operand();
            branches.push(SetOpBranch {
                op,
                all,
                body: rhs,
                span: op_span,
            });
        }
        let order_by = self.parse_order_by_clause()?;
        let limit = self.parse_limit_clause()?;
        if branches.is_empty() {
            let QueryBody::Union(mut u) = first_term else {
                unreachable!("parse_set_op_continuation called with set-op keyword present");
            };
            if !ctes.is_empty() {
                let mut combined = ctes;
                combined.extend(u.ctes);
                u.ctes = combined;
            }
            if !order_by.is_empty() {
                u.order_by = order_by;
            }
            if limit.is_some() {
                u.limit = limit;
            }
            return Ok(QueryBody::Union(u));
        }
        first_term.mark_set_op_operand();
        Ok(QueryBody::Union(Box::new(SetOpQuery {
            ctes,
            first: Box::new(first_term),
            branches,
            order_by,
            limit,
            nested: false,
        })))
    }

    fn parse_select_core(&mut self, parse_tail: bool) -> Result<SelectStmt<'a>, SqlError> {
        let into_allowed = std::mem::take(&mut self.into_allowed);
        self.expect_kw("SELECT")?;
        let mut distinct = false;
        let mut saw_quantifier = false;
        let mut saw_sql_no_cache = false;
        let mut calc_found_rows = false;
        loop {
            if self.consume_kw("STRAIGHT_JOIN")?
                || self.consume_kw("HIGH_PRIORITY")?
                || self.consume_kw("SQL_SMALL_RESULT")?
                || self.consume_kw("SQL_BIG_RESULT")?
                || self.consume_kw("SQL_BUFFER_RESULT")?
            {
                // These only advise MySQL's optimizer.
            } else if self.consume_kw("SQL_CALC_FOUND_ROWS")? {
                calc_found_rows = true;
            } else if !saw_quantifier
                && (self.consume_kw("DISTINCT")? || self.consume_kw("DISTINCTROW")?)
            {
                distinct = true;
                saw_quantifier = true;
            } else if !saw_quantifier && self.consume_kw("ALL")? {
                saw_quantifier = true;
            } else if !saw_sql_no_cache && self.consume_kw("SQL_NO_CACHE")? {
                saw_sql_no_cache = true;
            } else {
                break;
            }
        }

        let mut projection = Vec::with_capacity(4);
        loop {
            if matches!(self.current.kind, TokenKind::Star) {
                let star = self.advance()?;
                projection.push(SelectProjectionItem::Wildcard {
                    schema: None,
                    table: None,
                    span: star.span,
                });
            } else {
                let is_table_wildcard = matches!(
                    &self.current.kind,
                    TokenKind::Word(w) if !is_reserved_keyword(w)
                ) || matches!(self.current.kind, TokenKind::QuotedIdent(_));
                if is_table_wildcard && matches!(self.peek()?.kind, TokenKind::Dot) {
                    // Check for `table.*`, `db.table.*`, `table.col ...`, or `db.table.col ...`
                    let first_ident = self.parse_ident()?;
                    self.advance()?; // '.'
                    if matches!(self.current.kind, TokenKind::Star) {
                        let star = self.advance()?;
                        let span = Span::new(
                            first_ident.span.start,
                            star.span.end,
                            first_ident.span.line,
                            first_ident.span.column,
                        );
                        projection.push(SelectProjectionItem::Wildcard {
                            schema: None,
                            table: Some(first_ident),
                            span,
                        });
                    } else {
                        let item_start = first_ident.span.start;
                        let second_ident = self.parse_ident()?;
                        if matches!(self.current.kind, TokenKind::Dot) {
                            self.advance()?; // second '.'
                            if matches!(self.current.kind, TokenKind::Star) {
                                let star = self.advance()?;
                                let span = Span::new(
                                    first_ident.span.start,
                                    star.span.end,
                                    first_ident.span.line,
                                    first_ident.span.column,
                                );
                                projection.push(SelectProjectionItem::Wildcard {
                                    schema: Some(first_ident),
                                    table: Some(second_ident),
                                    span,
                                });
                            } else {
                                let col_ident = self.parse_ident()?;
                                let span = Span::new(
                                    first_ident.span.start,
                                    col_ident.span.end,
                                    first_ident.span.line,
                                    first_ident.span.column,
                                );
                                let lhs = Expr {
                                    kind: ExprKind::Column {
                                        schema: Some(Box::new(first_ident)),
                                        table: Some(second_ident),
                                        column: col_ident,
                                    },
                                    span,
                                };
                                self.grow(0)?;
                                let expr = self.parse_expr_with_lhs(lhs)?;
                                let item_end = expr.span.end;
                                let raw_text = self.lexer.source()[item_start..item_end].trim();
                                let alias = self.try_parse_column_alias()?;
                                projection.push(SelectProjectionItem::Expr {
                                    expr,
                                    alias,
                                    raw_text: Cow::Borrowed(raw_text),
                                });
                            }
                        } else {
                            let span = Span::new(
                                first_ident.span.start,
                                second_ident.span.end,
                                first_ident.span.line,
                                first_ident.span.column,
                            );
                            let lhs = Expr {
                                kind: ExprKind::Column {
                                    schema: None,
                                    table: Some(first_ident),
                                    column: second_ident,
                                },
                                span,
                            };
                            self.grow(0)?;
                            let expr = self.parse_expr_with_lhs(lhs)?;
                            let item_end = expr.span.end;
                            let raw_text = self.lexer.source()[item_start..item_end].trim();
                            let alias = self.try_parse_column_alias()?;
                            projection.push(SelectProjectionItem::Expr {
                                expr,
                                alias,
                                raw_text: Cow::Borrowed(raw_text),
                            });
                        }
                    }
                } else {
                    let item_start = self.current.span.start;
                    let expr = self.parse_expr()?;
                    let item_end = expr.span.end;
                    let raw_text = self.lexer.source()[item_start..item_end].trim();
                    let mut alias = self.try_parse_column_alias()?;
                    if alias.is_none()
                        && matches!(expr.kind, ExprKind::StrLit(_))
                        && let Some((end, first)) = &self.joined_literal
                        && *end == expr.span.end
                    {
                        alias = Some(Ident {
                            name: first.clone(),
                            quoted: true,
                            span: expr.span,
                        });
                    }
                    projection.push(SelectProjectionItem::Expr {
                        expr,
                        alias,
                        raw_text: Cow::Borrowed(raw_text),
                    });
                }
            }

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        let mut into = Vec::new();
        let mut outfile = None;
        if into_allowed && self.is_kw("INTO") {
            if self.at_into_file()? {
                outfile = Some(Box::new(self.parse_into_file()?));
            } else {
                into = self.parse_into_variables()?;
            }
        }

        // `FROM DUAL` reads no table.
        let (from, joins) = if self.consume_kw("FROM")? {
            if self.is_kw("DUAL") {
                self.advance()?;
                (None, Vec::new())
            } else {
                let (f, j) = self.parse_from_table_and_joins()?;
                (Some(f), j)
            }
        } else {
            (None, Vec::new())
        };

        let where_clause = if self.consume_kw("WHERE")? {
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

        // `WITH` may also begin a view's `WITH CHECK OPTION`.
        let rollup = !group_by.is_empty()
            && self.is_kw("WITH")
            && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("ROLLUP"));
        if rollup {
            self.advance()?;
            self.advance()?;
        }

        let having = if from.is_some() && self.consume_kw("HAVING")? {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let windows = self.parse_window_clause()?;
        self.resolve_projection_windows(&mut projection, &windows)?;

        let mut order_by = if parse_tail {
            self.parse_order_by_clause()?
        } else {
            Vec::new()
        };
        self.resolve_order_windows(&mut order_by, &windows)?;
        self.windows = windows;
        let limit = if parse_tail {
            self.parse_limit_clause()?
        } else {
            None
        };
        let mut lock_of = Vec::new();
        let lock = if parse_tail {
            self.parse_select_lock_clause(&mut lock_of)?
        } else {
            None
        };

        // The executor calls each joined table from the one before, and any expression of the
        // query from the last, so the tables are levels too.
        self.grow(self.peak + joins.len())?;
        Ok(SelectStmt {
            ctes: Vec::new(),
            distinct,
            projection,
            from,
            joins,
            where_clause,
            group_by,
            having,
            order_by,
            limit,
            lock,
            rollup,
            into,
            json_table: None,
            outfile,
            calc_found_rows,
            lock_of,
        })
    }

    fn parse_joins(&mut self) -> Result<Vec<JoinClause<'a>>, SqlError> {
        let mut joins = Vec::new();
        loop {
            let (jt, is_comma, natural) = if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
                (JoinType::Cross, true, false)
            } else if self.consume_kw("NATURAL")? {
                let nat_jt = if self.consume_kw("INNER")? {
                    self.expect_kw("JOIN")?;
                    JoinType::Inner
                } else if self.consume_kw("LEFT")? {
                    let _ = self.consume_kw("OUTER")?;
                    self.expect_kw("JOIN")?;
                    JoinType::Left
                } else if self.consume_kw("RIGHT")? {
                    let _ = self.consume_kw("OUTER")?;
                    self.expect_kw("JOIN")?;
                    JoinType::Right
                } else {
                    self.expect_kw("JOIN")?;
                    JoinType::Inner
                };
                (nat_jt, false, true)
            } else if self.consume_kw("INNER")? {
                self.expect_kw("JOIN")?;
                (JoinType::Inner, false, false)
            } else if self.consume_kw("LEFT")? {
                let _ = self.consume_kw("OUTER")?;
                self.expect_kw("JOIN")?;
                (JoinType::Left, false, false)
            } else if self.consume_kw("RIGHT")? {
                let _ = self.consume_kw("OUTER")?;
                self.expect_kw("JOIN")?;
                (JoinType::Right, false, false)
            } else if self.consume_kw("CROSS")? {
                self.expect_kw("JOIN")?;
                (JoinType::Cross, false, false)
            } else if self.consume_kw("JOIN")? {
                (JoinType::Inner, false, false)
            } else if self.consume_kw("STRAIGHT_JOIN")? {
                // Without `ON` it is a cross join, as `JOIN` is.
                (JoinType::Inner, false, false)
            } else {
                break;
            };
            let table = self.parse_table_ref()?;
            let (join_type, on, using_cols) = if is_comma {
                (JoinType::Cross, None, Vec::new())
            } else if natural {
                if self.is_kw("ON") || self.is_kw("USING") {
                    return Err(SqlError::syntax(
                        "NATURAL JOIN cannot specify an ON or USING clause",
                        Some(self.current.span),
                    ));
                }
                (jt, None, Vec::new())
            } else if self.consume_kw("USING")? {
                let cols = self.parse_ident_list_parens()?;
                if cols.is_empty() {
                    return Err(SqlError::syntax(
                        "USING clause requires at least one column",
                        Some(self.current.span),
                    ));
                }
                if self.is_kw("ON") {
                    return Err(SqlError::syntax(
                        "JOIN cannot specify both ON and USING clauses",
                        Some(self.current.span),
                    ));
                }
                let mut deduped: Vec<Ident<'a>> = Vec::with_capacity(cols.len());
                for c in cols {
                    if !deduped
                        .iter()
                        .any(|prev| prev.name.eq_ignore_ascii_case(c.name.as_ref()))
                    {
                        deduped.push(c);
                    }
                }
                let eff_jt = if matches!(jt, JoinType::Cross) {
                    JoinType::Inner
                } else {
                    jt
                };
                (eff_jt, None, deduped)
            } else if matches!(jt, JoinType::Left | JoinType::Right) {
                self.expect_kw("ON")?;
                (jt, Some(self.parse_expr()?), Vec::new())
            } else if self.consume_kw("ON")? {
                (JoinType::Inner, Some(self.parse_expr()?), Vec::new())
            } else {
                (JoinType::Cross, None, Vec::new())
            };
            joins.push(JoinClause {
                join_type,
                table,
                on,
                is_comma,
                natural,
                using_cols,
            });
            self.check_join_tables(&joins)?;
        }
        Ok(joins)
    }

    fn check_join_tables(&self, joins: &[JoinClause<'a>]) -> Result<(), SqlError> {
        if joins.len() >= MAX_JOIN_TABLES {
            return Err(SqlError::too_many_tables(
                MAX_JOIN_TABLES,
                Some(self.current.span),
            ));
        }
        Ok(())
    }

    /// Peeks past any leading `(` tokens starting at `self.current.span.start` to decide whether
    /// a parenthesized `FROM` factor begins a derived subquery (`SELECT`/`WITH`) or a parenthesized
    /// table/join expression (as emitted by MySQL 8.4 `SHOW CREATE VIEW` / `mysqldump`).
    fn lparen_starts_query(&self) -> bool {
        let Some(rest) = self.lexer.source().get(self.current.span.start..) else {
            return false;
        };
        let mut probe = Lexer::new(rest, self.lexer.no_backslash_escapes());
        let mut steps = 0usize;
        while steps <= MAX_EXPR_DEPTH {
            let Ok(tok) = probe.next_token() else {
                return false;
            };
            match tok.kind {
                TokenKind::LParen => {
                    steps += 1;
                }
                TokenKind::Word(w) => {
                    return self.word_starts_query(w);
                }
                _ => return false,
            }
        }
        false
    }

    /// Peeks past a parenthesized expression inside `IN (...)` to distinguish a subquery
    /// (e.g. `IN ((SELECT 1))` or `IN ((SELECT 1) INTERSECT (SELECT 1))`) from an expression list
    /// whose first item starts with a parenthesized scalar subquery (e.g. `IN ((SELECT 1) + 1)`
    /// or `IN ((SELECT 1), (SELECT 2))`).
    fn lparen_starts_in_subquery(&self) -> bool {
        fn is_in_subquery_follow_tok(kind: &TokenKind<'_>) -> bool {
            match kind {
                TokenKind::RParen => true,
                TokenKind::Word(w) => {
                    w.eq_ignore_ascii_case("UNION")
                        || w.eq_ignore_ascii_case("INTERSECT")
                        || w.eq_ignore_ascii_case("EXCEPT")
                        || w.eq_ignore_ascii_case("ORDER")
                        || w.eq_ignore_ascii_case("LIMIT")
                }
                _ => false,
            }
        }
        let Some(rest) = self.lexer.source().get(self.current.span.start..) else {
            return false;
        };
        let mut probe = Lexer::new(rest, self.lexer.no_backslash_escapes());
        let mut depth = 0usize;
        let mut saw_query_kw = false;
        let mut query_depth = 0usize;
        let mut in_tail = false;
        let mut expect_branch_modifier = false;
        let mut lead_parens = 0usize;
        loop {
            let Ok(tok) = probe.next_token() else {
                return false;
            };
            if in_tail {
                match tok.kind {
                    TokenKind::RParen => {
                        if depth == 0 {
                            return false;
                        }
                        depth -= 1;
                        if depth == 0 {
                            let Ok(after) = probe.next_token() else {
                                return false;
                            };
                            return is_in_subquery_follow_tok(&after.kind);
                        }
                    }
                    TokenKind::Word(w)
                        if w.eq_ignore_ascii_case("UNION")
                            || w.eq_ignore_ascii_case("INTERSECT")
                            || w.eq_ignore_ascii_case("EXCEPT") =>
                    {
                        in_tail = false;
                        saw_query_kw = false;
                        expect_branch_modifier = true;
                        lead_parens = 0;
                    }
                    TokenKind::Word(w)
                        if w.eq_ignore_ascii_case("ORDER") || w.eq_ignore_ascii_case("LIMIT") =>
                    {
                        in_tail = false;
                        query_depth = depth;
                    }
                    _ => return false,
                }
                continue;
            }
            match tok.kind {
                TokenKind::LParen => {
                    expect_branch_modifier = false;
                    depth += 1;
                    if !saw_query_kw {
                        lead_parens += 1;
                        if lead_parens > MAX_EXPR_DEPTH {
                            return false;
                        }
                    }
                }
                TokenKind::Word(w) if !saw_query_kw => {
                    if expect_branch_modifier
                        && (w.eq_ignore_ascii_case("ALL") || w.eq_ignore_ascii_case("DISTINCT"))
                    {
                        expect_branch_modifier = false;
                    } else if self.word_starts_query(w) {
                        expect_branch_modifier = false;
                        saw_query_kw = true;
                        query_depth = depth;
                    } else {
                        return false;
                    }
                }
                TokenKind::RParen => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                    if depth == 0 {
                        let Ok(after) = probe.next_token() else {
                            return false;
                        };
                        return is_in_subquery_follow_tok(&after.kind);
                    }
                    if saw_query_kw && depth < query_depth {
                        in_tail = true;
                    }
                }
                TokenKind::Eof => return false,
                _ => {
                    if !saw_query_kw {
                        return false;
                    }
                }
            }
        }
    }

    fn attach_query_tail(
        mut body: QueryBody<'a>,
        ctes: Vec<CteDef<'a>>,
        order_by: Vec<crate::ast::OrderByItem<'a>>,
        limit: Option<LimitClause>,
    ) -> QueryBody<'a> {
        let (inner_ctes, inner_order, inner_limit) = match &mut body {
            QueryBody::Select(sel) => (&mut sel.ctes, &mut sel.order_by, &mut sel.limit),
            QueryBody::Union(u) => (&mut u.ctes, &mut u.order_by, &mut u.limit),
        };
        if (!order_by.is_empty() && (!inner_order.is_empty() || inner_limit.is_some()))
            || (limit.is_some() && inner_limit.is_some())
            || (!ctes.is_empty() && !inner_ctes.is_empty())
        {
            return QueryBody::Union(Box::new(SetOpQuery {
                ctes,
                first: Box::new(body),
                branches: Vec::new(),
                order_by,
                limit,
                nested: false,
            }));
        }
        if !order_by.is_empty() {
            *inner_order = order_by;
        }
        if limit.is_some() {
            *inner_limit = limit;
        }
        if !ctes.is_empty() {
            *inner_ctes = ctes;
        }
        body
    }

    fn attach_subquery_order_limit(&mut self, expr: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        let Expr {
            kind: ExprKind::ScalarSubquery(body),
            span: subq_span,
        } = expr
        else {
            unreachable!("attach_subquery_order_limit requires ScalarSubquery");
        };
        let body = self.framed(self.height, |p| {
            let tail_order = p.parse_order_by_clause()?;
            let tail_limit = p.parse_limit_clause()?;
            Ok(Self::attach_query_tail(
                *body,
                Vec::new(),
                tail_order,
                tail_limit,
            ))
        })?;
        let body = Box::new(body);
        Ok(Expr {
            kind: ExprKind::ScalarSubquery(body),
            span: subq_span,
        })
    }

    fn is_explicit_join_start(&self) -> bool {
        self.is_kw("NATURAL")
            || self.is_kw("INNER")
            || self.is_kw("LEFT")
            || self.is_kw("RIGHT")
            || self.is_kw("CROSS")
            || self.is_kw("JOIN")
    }

    fn parse_from_table_and_joins(
        &mut self,
    ) -> Result<(TableRef<'a>, Vec<JoinClause<'a>>), SqlError> {
        let (from, mut joins, has_comma_in_paren) = self.parse_from_factor()?;
        if has_comma_in_paren && self.is_explicit_join_start() {
            return Err(SqlError::unsupported(
                "Parenthesized comma join followed by explicit JOIN is not supported",
                Some(self.current.span),
            ));
        }
        let more_joins = self.parse_joins()?;
        joins.extend(more_joins);
        self.check_join_tables(&joins)?;
        Ok((from, joins))
    }

    fn parse_from_factor(&mut self) -> Result<(TableRef<'a>, Vec<JoinClause<'a>>, bool), SqlError> {
        if matches!(self.current.kind, TokenKind::LParen)
            && (std::mem::take(&mut self.in_join_parens) || !self.lparen_starts_query())
        {
            let open = self.advance()?;
            // The probe looked past every following `(`, so its answer holds for those too.
            // Asking again at each one would be quadratic.
            self.in_join_parens = matches!(self.current.kind, TokenKind::LParen);
            self.enter_nesting(open.span)?;
            let res = self.parse_from_table_and_joins();
            self.leave_nesting();
            let (from, joins) = res?;
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let has_comma_in_paren = joins.iter().any(|j| j.is_comma);
            return Ok((from, joins, has_comma_in_paren));
        }
        let from = self.parse_table_ref()?;
        Ok((from, Vec::new(), false))
    }

    fn parse_table_ref(&mut self) -> Result<TableRef<'a>, SqlError> {
        let lateral_span = if self.is_kw("LATERAL") {
            let tok = self.advance()?;
            if !matches!(self.current.kind, TokenKind::LParen) {
                return Err(self.unexpected_token("'(' after LATERAL"));
            }
            Some(tok.span)
        } else {
            None
        };
        if matches!(self.current.kind, TokenKind::LParen) {
            let open = self.advance()?;
            let query = self.parse_subquery_body(open.span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let alias = self.try_parse_optional_alias()?;
            if alias.is_none() {
                return Err(SqlError::derived_table_must_have_alias(Some(open.span)));
            }
            let mut query = query;
            let close_of_columns = self.parse_derived_columns(&mut query)?;
            let start_span = lateral_span.unwrap_or(open.span);
            let end = alias.as_ref().map_or(close.span.end, |a| a.span.end);
            let end = close_of_columns.unwrap_or(end);
            return Ok(TableRef {
                source: TableSource::Derived(Box::new(query)),
                alias,
                index_hints: Vec::new(),
                lateral: lateral_span.is_some(),
                span: Span::new(start_span.start, end, start_span.line, start_span.column),
            });
        }
        let first = self.parse_ident()?;
        if first.name.eq_ignore_ascii_case("JSON_TABLE")
            && matches!(self.current.kind, TokenKind::LParen)
        {
            return self.parse_json_table(first.span);
        }
        let (source, mut end) = if matches!(self.current.kind, TokenKind::Dot) {
            self.advance()?;
            let name = self.parse_ident()?;
            let e = name.span.end;
            (
                TableSource::Named {
                    schema: Some(first.clone()),
                    name,
                },
                e,
            )
        } else {
            let e = first.span.end;
            (
                TableSource::Named {
                    schema: None,
                    name: first.clone(),
                },
                e,
            )
        };
        self.reject_partition_clause()?;
        let alias = self.try_parse_optional_alias()?;
        if let Some(ref a) = alias {
            end = a.span.end;
        }
        let index_hints = self.parse_index_hints()?;
        Ok(TableRef {
            source,
            alias,
            index_hints,
            lateral: false,
            span: Span::new(first.span.start, end, first.span.line, first.span.column),
        })
    }

    /// `JSON_TABLE(doc, path COLUMNS (..)) [AS] alias`: a lateral derived table that selects the
    /// document; see `JsonTable`.
    #[inline(never)]
    fn parse_json_table(&mut self, start: Span) -> Result<TableRef<'a>, SqlError> {
        self.advance()?;
        let document = self.parse_expr()?;
        self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
        let path = self.parse_json_table_string()?;
        let columns = self.parse_json_table_columns(0)?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        let alias = self.try_parse_optional_alias()?;
        let Some(end) = alias.as_ref().map(|a| a.span.end) else {
            return Err(SqlError::derived_table_must_have_alias(Some(close.span)));
        };
        let span = Span::new(start.start, end, start.line, start.column);
        let mut select = queries::bare_select(vec![SelectProjectionItem::Expr {
            expr: document,
            alias: None,
            raw_text: Cow::Borrowed("json_table"),
        }]);
        select.json_table = Some(Box::new(JsonTable {
            path,
            columns,
            plan: Default::default(),
        }));
        Ok(TableRef {
            source: TableSource::Derived(Box::new(QueryBody::Select(Box::new(select)))),
            alias,
            lateral: true,
            index_hints: Vec::new(),
            span,
        })
    }

    fn parse_json_table_string(&mut self) -> Result<String, SqlError> {
        let e = self.parse_primary()?;
        match e.kind {
            ExprKind::StrLit(s) => Ok(s.into_owned()),
            _ => Err(SqlError::syntax("Expected a string literal", Some(e.span))),
        }
    }

    fn parse_json_table_columns(&mut self, depth: usize) -> Result<Vec<JsonTableColumn>, SqlError> {
        self.expect_kw("COLUMNS")?;
        let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        if depth > 32 {
            return Err(SqlError::syntax(
                "NESTED PATH is nested too deeply",
                Some(open.span),
            ));
        }
        let mut columns = Vec::new();
        loop {
            let nested = self.is_kw("NESTED");
            let name = self.parse_ident()?;
            if nested && (self.is_kw("PATH") || matches!(self.current.kind, TokenKind::StrLit(_))) {
                self.consume_kw("PATH")?;
                let path = self.parse_json_table_string()?;
                let inner = self.parse_json_table_columns(depth + 1)?;
                columns.push(JsonTableColumn::Nested(path, inner));
            } else if self.consume_kw("FOR")? {
                self.expect_kw("ORDINALITY")?;
                columns.push(JsonTableColumn::Ordinality(name.name.into_owned()));
            } else {
                let (col_type, fsp, _, _, members) =
                    self.parse_column_type(&mut NumberModifiers::default())?;
                if self.consume_kw("COLLATE")? {
                    self.parse_word_or_str("collation name")?;
                }
                let exists = self.consume_kw("EXISTS")?;
                self.expect_kw("PATH")?;
                let path = self.parse_json_table_string()?;
                let mut on = [JsonTableOn::Null, JsonTableOn::Null];
                while !matches!(self.current.kind, TokenKind::Comma | TokenKind::RParen) {
                    let action = if self.consume_kw("NULL")? {
                        JsonTableOn::Null
                    } else if self.consume_kw("ERROR")? {
                        JsonTableOn::Error
                    } else {
                        self.expect_kw("DEFAULT")?;
                        JsonTableOn::Default(self.parse_json_table_string()?)
                    };
                    self.expect_kw("ON")?;
                    if self.consume_kw("EMPTY")? {
                        on[0] = action;
                    } else {
                        self.expect_kw("ERROR")?;
                        on[1] = action;
                    }
                }
                let [on_empty, on_error] = on;
                columns.push(JsonTableColumn::Value(
                    name.name.into_owned(),
                    JsonTableValue {
                        col_type,
                        fsp,
                        members,
                        path,
                        exists,
                        on_empty,
                        on_error,
                    },
                ));
            }
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok(columns)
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
        let temporary = self.consume_kw("TEMPORARY")?;
        self.expect_kw("TABLE")?;
        let if_not_exists = if self.consume_kw("IF")? {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let table = self.parse_qualified_table()?;
        if let Some(like) = self.parse_create_table_like()? {
            return Ok(CreateTableStmt {
                if_not_exists,
                temporary,
                table,
                columns: Vec::new(),
                table_pk: Vec::new(),
                table_indexes: Vec::new(),
                foreign_keys: Vec::new(),
                check_constraints: Vec::new(),
                auto_increment_start: None,
                default_collation: None,
                like: Some(like),
                primary_extra: IndexExtra::default(),
                comment: String::new(),
                legacy_collation: None,
                source: None,
                warnings: Vec::new(),
            });
        }
        let mut elements = TableElements::default();
        if matches!(self.current.kind, TokenKind::LParen) && !self.starts_query_in_parens()? {
            self.advance()?;
            if matches!(self.current.kind, TokenKind::RParen) {
                return Err(SqlError::syntax(
                    "Table must define at least one column",
                    Some(self.current.span),
                ));
            }
            loop {
                self.parse_table_element(&mut elements)?;
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        }
        let mut options = TableOptions::default();
        while self.parse_table_option(&mut options)? {
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
                if matches!(self.current.kind, TokenKind::Semicolon | TokenKind::Eof) {
                    return Err(self.unexpected_token("table option after ','"));
                }
            }
        }
        let source = self.parse_create_source()?;
        if elements.columns.is_empty() && source.is_none() {
            return Err(SqlError::syntax(
                "Table must define at least one column",
                Some(table.span()),
            ));
        }
        let (default_collation, legacy_collation) = options.collation()?;
        Ok(CreateTableStmt {
            if_not_exists,
            temporary,
            table,
            columns: elements.columns,
            table_pk: elements.table_pk,
            table_indexes: elements.table_indexes,
            foreign_keys: elements.foreign_keys,
            check_constraints: elements.check_constraints,
            auto_increment_start: options.auto_increment.map(|v| v.max(1)),
            default_collation,
            like: None,
            primary_extra: elements.primary_extra,
            comment: options.comment.unwrap_or_default(),
            legacy_collation,
            source,
            warnings: std::mem::take(&mut self.ddl_warnings),
        })
    }

    fn parse_column_def(&mut self) -> Result<ColumnDefAst<'a>, SqlError> {
        let name = self.parse_ident()?;
        // `SERIAL` is `BIGINT UNSIGNED NOT NULL AUTO_INCREMENT UNIQUE`.
        let serial = self.consume_kw("SERIAL")?;
        let national = self.is_national_type()?;
        let mut number = NumberModifiers::default();
        let (mut col_type, temporal_fsp, display_width, zerofill, enum_values) = if serial {
            (ColumnType::BigIntUnsigned, 0, None, false, Vec::new())
        } else {
            self.parse_column_type(&mut number)?
        };
        let mut explicit_not_null = false;
        let mut explicit_null = false;
        let mut primary_key = false;
        let mut unique = serial;
        let mut legacy_collation = None;
        let mut charset_binary_attr = false;
        let mut auto_increment = serial;
        let mut default_current_timestamp = false;
        let mut default_current_timestamp_fsp: u8 = 0;
        let mut default_value: Option<Expr<'a>> = None;
        let mut default_expr = None;
        let mut on_update_now = None;
        let mut invisible = false;
        let mut comment = String::new();
        let mut references: Option<InlineForeignKeyAst<'a>> = None;
        let mut checks: Vec<CheckConstraintAst<'a>> = Vec::new();
        let mut col_charset: Option<(String, Span)> = None;
        let mut col_collation: Option<(Collation, String, Span)> = None;
        let mut col_binary_attr_span: Option<Span> = None;
        let mut generated: Option<GeneratedColAst<'a>> = None;

        loop {
            if self.is_kw("CHARACTER") || self.is_kw("CHARSET") || self.is_kw("CHAR") {
                let kw_span = self.current.span;
                if !self.consume_kw("CHARSET")? {
                    self.advance()?;
                    self.expect_kw("SET")?;
                }
                let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                col_charset = Some((self.check_charset(&cs, cs_span)?, kw_span));
            } else if self.consume_kw("ASCII")? {
                self.ddl_warnings.push((1287, ASCII_DEPRECATED));
                col_charset = Some(("latin1".to_owned(), self.current.span));
            } else if self.consume_kw("COLLATE")? {
                let (coll_name, coll_span) = self.parse_word_or_str("collation name")?;
                let coll = match legacy_collation_of(&coll_name) {
                    Some((name, _, coll)) => {
                        legacy_collation = Some(name);
                        coll
                    }
                    None => {
                        legacy_collation = None;
                        Collation::from_name(&coll_name).ok_or_else(|| {
                            SqlError::unknown_collation(&coll_name, Some(coll_span))
                        })?
                    }
                };
                col_collation = Some((coll, coll_name.into_owned(), coll_span));
            } else if self.is_kw("BINARY") {
                col_binary_attr_span = Some(self.current.span);
                charset_binary_attr = true;
                self.ddl_warnings.push((1287, BINARY_DEPRECATED));
                self.advance()?;
            } else if self.consume_kw("COLUMN_FORMAT")? {
                if !(self.consume_kw("FIXED")?
                    || self.consume_kw("DYNAMIC")?
                    || self.consume_kw("DEFAULT")?)
                {
                    return Err(self.unexpected_token("FIXED, DYNAMIC, or DEFAULT"));
                }
            } else if self.consume_kw("STORAGE")? {
                if !(self.consume_kw("DISK")?
                    || self.consume_kw("MEMORY")?
                    || self.consume_kw("DEFAULT")?)
                {
                    return Err(self.unexpected_token("DISK, MEMORY, or DEFAULT"));
                }
            } else if self.consume_kw("SERIAL")? {
                self.expect_kw("DEFAULT")?;
                self.expect_kw("VALUE")?;
                explicit_not_null = true;
                auto_increment = true;
                unique = true;
            } else if self.consume_kw("KEY")? {
                primary_key = true;
            } else if self.consume_kw("PRIMARY")? {
                let key_span = self.expect_kw("KEY")?;
                if primary_key {
                    return Err(SqlError::syntax(
                        "Duplicate PRIMARY KEY constraint on column",
                        Some(key_span),
                    ));
                }
                primary_key = true;
            } else if self.consume_kw("AUTO_INCREMENT")? {
                auto_increment = true;
            } else if self.consume_kw("COMMENT")? {
                comment = self.parse_word_or_str("column comment")?.0.to_string();
            } else if self.consume_kw("VISIBLE")? {
                invisible = false;
            } else if self.consume_kw("INVISIBLE")? {
                invisible = true;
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
            } else if self.is_kw("DEFAULT") {
                let def_span = self.advance()?.span;
                if default_value.is_some() || default_expr.is_some() || default_current_timestamp {
                    return Err(SqlError::syntax(
                        "Duplicate DEFAULT constraint on column",
                        Some(def_span),
                    ));
                }
                if self.consume_kw("CURRENT_TIMESTAMP")?
                    || self.consume_kw("LOCALTIMESTAMP")?
                    || self.consume_kw("LOCALTIME")?
                    || self.consume_kw("NOW")?
                {
                    let mut fsp_val = 0u8;
                    if matches!(self.current.kind, TokenKind::LParen) {
                        self.advance()?;
                        if !matches!(self.current.kind, TokenKind::RParen) {
                            let tok = self.expect_kind(
                                "CURRENT_TIMESTAMP fractional precision (0..=6)",
                                |k| matches!(k, TokenKind::IntLit(_)),
                            )?;
                            let TokenKind::IntLit(fsp) = tok.kind else {
                                unreachable!();
                            };
                            if fsp > 6 {
                                return Err(SqlError::syntax(
                                    format!(
                                        "Invalid CURRENT_TIMESTAMP precision {fsp}; expected 0..=6"
                                    ),
                                    Some(tok.span),
                                ));
                            }
                            fsp_val = fsp as u8;
                        }
                        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                    }
                    default_current_timestamp = true;
                    default_current_timestamp_fsp = fsp_val;
                } else {
                    if matches!(self.current.kind, TokenKind::LParen) {
                        default_expr = Some(self.parse_default_expr()?);
                    } else {
                        default_value = Some(self.parse_default_literal()?);
                    }
                }
            } else if self.is_kw("ON") {
                let on_span = self.advance()?.span;
                if generated.is_some() {
                    self.expect_kw("UPDATE")?;
                    return Err(SqlError::generated_col_unsupported(
                        "ON UPDATE",
                        Some(on_span),
                    ));
                }
                on_update_now = Some(self.parse_on_update_now()?);
            } else if self.is_kw("REFERENCES") {
                let ref_span = self.advance()?.span;
                if references.is_some() {
                    return Err(SqlError::syntax(
                        "Duplicate REFERENCES constraint on column",
                        Some(ref_span),
                    ));
                }
                let ref_table = self.parse_qualified_table()?;
                let ref_cols = self.parse_ident_list_parens()?;
                if ref_cols.len() != 1 {
                    return Err(SqlError::syntax(
                        "Inline column REFERENCES must specify a single referenced column",
                        Some(ref_span),
                    ));
                }
                let (on_delete, on_update) = self.parse_fk_referential_actions()?;
                references = Some(InlineForeignKeyAst {
                    ref_table,
                    ref_column: ref_cols.into_iter().next().expect("1 col"),
                    on_delete,
                    on_update,
                    span: ref_span,
                });
            } else if self.is_kw("CONSTRAINT") {
                let start_span = self.advance()?.span;
                let cname = if self.is_kw("CHECK") {
                    None
                } else {
                    Some(self.parse_ident()?)
                };
                checks.push(self.parse_check_constraint(cname, Some(name.clone()), start_span)?);
            } else if self.is_kw("CHECK") {
                let start_span = self.current.span;
                checks.push(self.parse_check_constraint(None, Some(name.clone()), start_span)?);
            } else if self.is_kw("GENERATED") || self.is_kw("AS") {
                let gen_span = self.current.span;
                if generated.is_some() {
                    return Err(SqlError::syntax(
                        "Duplicate generated column definition",
                        Some(gen_span),
                    ));
                }
                if self.consume_kw("GENERATED")? {
                    self.expect_kw("ALWAYS")?;
                }
                self.expect_kw("AS")?;
                let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
                let expr_start = self.current.span.start;
                self.enter_nesting(open.span)?;
                let expr_res = self.parse_expr();
                self.leave_nesting();
                let expr = expr_res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                let expr_sql = match self.stored_text(expr_start, close.span.start) {
                    Cow::Borrowed(text) => Cow::Borrowed(text.trim()),
                    Cow::Owned(text) => Cow::Owned(text.trim().to_owned()),
                };
                let storage = if self.consume_kw("STORED")? {
                    GeneratedStorage::Stored
                } else {
                    let _ = self.consume_kw("VIRTUAL")?;
                    GeneratedStorage::Virtual
                };
                generated = Some(GeneratedColAst {
                    expr,
                    expr_sql,
                    storage,
                });
            } else {
                break;
            }
        }

        if serial {
            explicit_not_null = true;
        }
        if generated.is_some() && on_update_now.is_some() {
            return Err(SqlError::generated_col_unsupported("ON UPDATE", None));
        }
        if !col_type.is_text_like() {
            if let Some((_, kw_span)) = &col_charset {
                return Err(SqlError::syntax(
                    format!(
                        "CHARACTER SET clause is not allowed on non-text column '{}'",
                        name.name
                    ),
                    Some(*kw_span),
                ));
            }
            if let Some((_, _, coll_span)) = &col_collation {
                return Err(SqlError::syntax(
                    format!(
                        "COLLATE clause is not allowed on non-text column '{}'",
                        name.name
                    ),
                    Some(*coll_span),
                ));
            }
            if let Some(bin_span) = col_binary_attr_span {
                return Err(SqlError::syntax(
                    format!(
                        "BINARY attribute is not allowed on non-text column '{}'",
                        name.name
                    ),
                    Some(bin_span),
                ));
            }
        }
        if national {
            self.ddl_warnings.push((3720, NATIONAL_DEPRECATED));
            if col_charset.is_none() && legacy_collation.is_none() {
                col_charset = Some(("utf8mb3".to_owned(), name.span));
            }
        }
        if let (Some((cs, _)), Some((coll, coll_name, coll_span))) = (&col_charset, &col_collation)
        {
            let belongs = match legacy_collation.and_then(legacy_collation_of) {
                Some((_, charset, _)) => charset == cs,
                None => legacy_charset(cs).is_none() && coll.charset_name() == cs,
            };
            if !belongs {
                return Err(SqlError::collation_charset_mismatch(
                    coll_name,
                    cs,
                    Some(*coll_span),
                ));
            }
        }
        if col_collation.is_none()
            && let Some(default) = col_charset.as_ref().and_then(|(cs, _)| legacy_charset(cs))
        {
            let binary = if charset_binary_attr {
                default.split('_').next().map(|cs| format!("{cs}_bin"))
            } else {
                None
            };
            let (legacy, _, coll) = legacy_collation_of(binary.as_deref().unwrap_or(default))
                .expect("every legacy charset has its collations");
            legacy_collation = Some(legacy);
            col_collation = Some((
                coll,
                legacy.to_owned(),
                col_binary_attr_span.unwrap_or(name.span),
            ));
        }
        let mut final_collation = col_collation.map(|(c, _, _)| c);
        if final_collation.is_none() && col_binary_attr_span.is_some() {
            final_collation = Some(Collation::Utf8mb4Bin);
        }
        if col_charset.as_ref().map(|(s, _)| s.as_str()) == Some("binary") {
            col_type = match col_type {
                ColumnType::Char(0) => {
                    return Err(SqlError::syntax(
                        "Invalid BINARY length 0; expected 1..=255",
                        col_charset.as_ref().map(|(_, sp)| *sp),
                    ));
                }
                ColumnType::Char(n) => ColumnType::Binary(n),
                ColumnType::Varchar(n) => ColumnType::VarBinary(n),
                ColumnType::Text => ColumnType::Blob,
                other => other,
            };
            final_collation = Some(Collation::Binary);
        }
        Ok(ColumnDefAst {
            name,
            col_type,
            temporal_fsp,
            not_null: explicit_not_null || primary_key || auto_increment,
            explicit_null,
            primary_key,
            unique,
            auto_increment,
            default_current_timestamp,
            default_current_timestamp_fsp,
            default_value,
            default_expr,
            on_update_now,
            invisible,
            comment,
            references,
            checks,
            collation: final_collation,
            zerofill,
            display_width,
            enum_values,
            float_scale: number.scale,
            legacy_collation,
            unsigned_number: number.unsigned,
            generated,
        })
    }

    /// The size class of `TEXT` or `BLOB`, with or without a length in units of `unit` bytes.
    fn parse_lob_length(&mut self, type_name: &str, unit: u64) -> Result<u8, SqlError> {
        if !matches!(self.current.kind, TokenKind::LParen) {
            return Ok(LOB_PLAIN);
        }
        self.advance()?;
        let tok = self.expect_kind("non-negative integer length", |k| {
            matches!(k, TokenKind::IntLit(_))
        })?;
        let TokenKind::IntLit(raw_len) = tok.kind else {
            unreachable!();
        };
        let len = u64::try_from(raw_len)
            .ok()
            .filter(|&len| len <= u64::from(u32::MAX))
            .ok_or_else(|| {
                SqlError::syntax(
                    format!("Invalid {type_name} length {raw_len}; expected 0..=4294967295"),
                    Some(tok.span),
                )
            })?;
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok(lob_class_for(len * unit))
    }

    fn consume_optional_display_width(&mut self) -> Result<Option<u8>, SqlError> {
        if matches!(self.current.kind, TokenKind::LParen) {
            self.advance()?;
            let tok = self.expect_kind("positive integer width", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(w) = tok.kind else {
                unreachable!();
            };
            if w == 0 || w > 255 {
                return Err(SqlError::syntax(
                    format!("Display width out of range for column: {w} (expected 1..=255)"),
                    Some(tok.span),
                ));
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            Ok(Some(w as u8))
        } else {
            Ok(None)
        }
    }

    fn parse_int_modifiers(&mut self) -> Result<(bool, bool), SqlError> {
        let mut unsigned = false;
        let mut seen_signed = false;
        let mut zerofill = false;
        loop {
            if self.is_kw("UNSIGNED") {
                let sp = self.current.span;
                self.advance()?;
                if seen_signed {
                    return Err(SqlError::syntax(
                        "Conflicting SIGNED and UNSIGNED attributes on column",
                        Some(sp),
                    ));
                }
                unsigned = true;
            } else if self.is_kw("ZEROFILL") {
                let sp = self.current.span;
                self.advance()?;
                if seen_signed {
                    return Err(SqlError::syntax(
                        "Conflicting SIGNED and ZEROFILL attributes on column",
                        Some(sp),
                    ));
                }
                zerofill = true;
                unsigned = true;
            } else if self.is_kw("SIGNED") {
                let sp = self.current.span;
                self.advance()?;
                if unsigned || zerofill {
                    return Err(SqlError::syntax(
                        "Conflicting SIGNED and UNSIGNED/ZEROFILL attributes on column",
                        Some(sp),
                    ));
                }
                seen_signed = true;
            } else {
                break;
            }
        }
        Ok((unsigned, zerofill))
    }

    fn parse_enum_or_set_members(&mut self, type_name: &str) -> Result<Vec<String>, SqlError> {
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let mut members = Vec::new();
        loop {
            let tok = self.expect_kind("string literal member", |k| {
                matches!(k, TokenKind::StrLit(_))
            })?;
            let TokenKind::StrLit(s) = tok.kind else {
                unreachable!();
            };
            if s.len() > u16::MAX as usize {
                return Err(SqlError::syntax(
                    format!(
                        "{type_name} member exceeds maximum length of {} bytes",
                        u16::MAX
                    ),
                    Some(tok.span),
                ));
            }
            members.push(s.into_owned());
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        if members.is_empty() {
            return Err(SqlError::syntax(
                format!("{type_name} must declare at least one member"),
                Some(close.span),
            ));
        }
        if type_name == "ENUM" && members.len() > u16::MAX as usize {
            return Err(SqlError::syntax(
                format!(
                    "ENUM column exceeds maximum of {} members (got {})",
                    u16::MAX,
                    members.len()
                ),
                Some(close.span),
            ));
        }
        if type_name == "SET" && members.len() > 64 {
            return Err(SqlError::syntax(
                format!(
                    "SET column exceeds maximum of 64 members (got {})",
                    members.len()
                ),
                Some(close.span),
            ));
        }
        Ok(members)
    }

    #[allow(clippy::type_complexity)]
    fn parse_column_type(
        &mut self,
        number: &mut NumberModifiers,
    ) -> Result<(ColumnType, u8, Option<u8>, bool, Vec<String>), SqlError> {
        let word = self.parse_type_word()?;
        if word == "INT" {
            let (w, unsigned, zerofill) = self.parse_int_options()?;
            let ty = if unsigned {
                ColumnType::IntUnsigned
            } else {
                ColumnType::Int
            };
            let dw = w.or(if zerofill {
                Some(if unsigned { 10 } else { 11 })
            } else {
                None
            });
            Ok((ty, 0, dw, zerofill, Vec::new()))
        } else if word == "BIGINT" {
            let (w, unsigned, zerofill) = self.parse_int_options()?;
            let ty = if unsigned {
                ColumnType::BigIntUnsigned
            } else {
                ColumnType::BigInt
            };
            let dw = w.or(if zerofill { Some(20) } else { None });
            Ok((ty, 0, dw, zerofill, Vec::new()))
        } else if word == "MEDIUMINT" {
            let (w, unsigned, zerofill) = self.parse_int_options()?;
            let ty = if unsigned {
                ColumnType::MediumIntUnsigned
            } else {
                ColumnType::MediumInt
            };
            let dw = w.or(if zerofill {
                Some(if unsigned { 8 } else { 9 })
            } else {
                None
            });
            Ok((ty, 0, dw, zerofill, Vec::new()))
        } else if word == "SMALLINT" {
            let (w, unsigned, zerofill) = self.parse_int_options()?;
            let ty = if unsigned {
                ColumnType::SmallIntUnsigned
            } else {
                ColumnType::SmallInt
            };
            let dw = w.or(if zerofill {
                Some(if unsigned { 5 } else { 6 })
            } else {
                None
            });
            Ok((ty, 0, dw, zerofill, Vec::new()))
        } else if word == "TINYINT" {
            let (w, unsigned, zerofill) = self.parse_int_options()?;
            let ty = if unsigned {
                ColumnType::TinyIntUnsigned
            } else {
                ColumnType::TinyInt
            };
            let dw = w.or(if zerofill {
                Some(if unsigned { 3 } else { 4 })
            } else {
                None
            });
            Ok((ty, 0, dw, zerofill, Vec::new()))
        } else if word == "BOOL" {
            // `BOOLEAN` is `TINYINT(1)`, which clients read as a boolean.
            Ok((ColumnType::TinyInt, 0, Some(1), false, Vec::new()))
        } else if word == "FLOAT" {
            let mut ty = ColumnType::Float;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let p_tok =
                    self.expect_kind("FLOAT precision", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(p) = p_tok.kind else {
                    unreachable!();
                };
                if p > 53 {
                    return Err(SqlError::syntax(
                        format!("Invalid FLOAT precision {p}; expected 0..=53"),
                        Some(p_tok.span),
                    ));
                }
                if matches!(self.current.kind, TokenKind::Comma) {
                    number.scale = Some(self.parse_float_scale(p, p_tok.span)?);
                    self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                } else {
                    self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                    ty = if p <= 24 {
                        ColumnType::Float
                    } else {
                        ColumnType::Double
                    };
                }
            }
            self.parse_number_modifiers(number)?;
            Ok((ty, 0, None, false, Vec::new()))
        } else if word == "DOUBLE" {
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let p_tok =
                    self.expect_kind("DOUBLE precision", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(p) = p_tok.kind else {
                    unreachable!();
                };
                number.scale = Some(self.parse_float_scale(p, p_tok.span)?);
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            self.parse_number_modifiers(number)?;
            Ok((ColumnType::Double, 0, None, false, Vec::new()))
        } else if word == "DECIMAL" {
            let (precision, scale) = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let p_tok =
                    self.expect_kind("DECIMAL precision", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(raw_p) = p_tok.kind else {
                    unreachable!();
                };
                if raw_p == 0 || raw_p > u128::from(crate::types::MAX_DECIMAL_PRECISION) {
                    return Err(SqlError::syntax(
                        format!(
                            "Invalid DECIMAL precision {raw_p}; expected 1..={}",
                            crate::types::MAX_DECIMAL_PRECISION
                        ),
                        Some(p_tok.span),
                    ));
                }
                let p = raw_p as u8;
                let s = if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                    let s_tok =
                        self.expect_kind("DECIMAL scale", |k| matches!(k, TokenKind::IntLit(_)))?;
                    let TokenKind::IntLit(raw_s) = s_tok.kind else {
                        unreachable!();
                    };
                    if raw_s > u128::from(p) || raw_s > u128::from(crate::types::MAX_DECIMAL_SCALE)
                    {
                        return Err(SqlError::syntax(
                            format!(
                                "Invalid DECIMAL scale {raw_s}; expected 0..={}",
                                p.min(crate::types::MAX_DECIMAL_SCALE)
                            ),
                            Some(s_tok.span),
                        ));
                    }
                    raw_s as u8
                } else {
                    0
                };
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                (p, s)
            } else {
                (10, 0)
            };
            self.parse_number_modifiers(number)?;
            Ok((
                ColumnType::Decimal { precision, scale },
                0,
                None,
                false,
                Vec::new(),
            ))
        } else if word == "DATE" {
            Ok((ColumnType::Date, 0, None, false, Vec::new()))
        } else if word == "DATETIME" {
            let mut fsp_val = 0u8;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("DATETIME fractional precision", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(fsp) = tok.kind else {
                    unreachable!();
                };
                if fsp > 6 {
                    return Err(SqlError::syntax(
                        format!("Invalid DATETIME precision {fsp}; expected 0..=6"),
                        Some(tok.span),
                    ));
                }
                fsp_val = fsp as u8;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok((ColumnType::DateTime, fsp_val, None, false, Vec::new()))
        } else if word == "TIMESTAMP" {
            let mut fsp_val = 0u8;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("TIMESTAMP fractional precision", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(fsp) = tok.kind else {
                    unreachable!();
                };
                if fsp > 6 {
                    return Err(SqlError::syntax(
                        format!("Invalid TIMESTAMP precision {fsp}; expected 0..=6"),
                        Some(tok.span),
                    ));
                }
                fsp_val = fsp as u8;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok((ColumnType::Timestamp, fsp_val, None, false, Vec::new()))
        } else if word == "TIME" {
            let mut fsp_val = 0u8;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("TIME fractional precision", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(fsp) = tok.kind else {
                    unreachable!();
                };
                if fsp > 6 {
                    return Err(SqlError::syntax(
                        format!("Invalid TIME precision {fsp}; expected 0..=6"),
                        Some(tok.span),
                    ));
                }
                fsp_val = fsp as u8;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok((ColumnType::Time, fsp_val, None, false, Vec::new()))
        } else if word == "YEAR" {
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("YEAR display width (4)", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(w) = tok.kind else {
                    unreachable!();
                };
                if w != 4 {
                    return Err(SqlError::syntax(
                        format!(
                            "Invalid YEAR({w}); only YEAR or YEAR(4) is supported in MySQL 8.4"
                        ),
                        Some(tok.span),
                    ));
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok((ColumnType::Year, 0, None, false, Vec::new()))
        } else if word == "BIT" {
            let width = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok =
                    self.expect_kind("BIT width (1..=64)", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(w) = tok.kind else {
                    unreachable!();
                };
                if w == 0 || w > 64 {
                    return Err(SqlError::syntax(
                        format!("Invalid BIT width {w}; expected 1..=64"),
                        Some(tok.span),
                    ));
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                w as u8
            } else {
                1u8
            };
            Ok((ColumnType::Bit(width), 0, None, false, Vec::new()))
        } else if word == "CHAR" {
            let len = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("non-negative integer length", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(raw_len) = tok.kind else {
                    unreachable!();
                };
                if raw_len > 255 {
                    return Err(SqlError::syntax(
                        format!("Invalid CHAR length {raw_len}; expected 0..=255"),
                        Some(tok.span),
                    ));
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                raw_len as u32
            } else {
                1u32
            };
            Ok((ColumnType::Char(len), 0, None, false, Vec::new()))
        } else if word == "ENUM" {
            let members = self.parse_enum_or_set_members("ENUM")?;
            Ok((ColumnType::Enum, 0, None, false, members))
        } else if word == "SET" {
            let members = self.parse_enum_or_set_members("SET")?;
            Ok((ColumnType::Set, 0, None, false, members))
        } else if word == "VARCHAR" {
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
            Ok((
                ColumnType::Varchar(raw_len as u32),
                0,
                None,
                false,
                Vec::new(),
            ))
        } else if word == "TEXT" {
            // `TEXT(M)` asks for room for M characters of up to 4 bytes each.
            let class = self.parse_lob_length("TEXT", 4)?;
            Ok((ColumnType::Text, 0, Some(class), false, Vec::new()))
        } else if word == "TINYTEXT" {
            Ok((ColumnType::Text, 0, Some(LOB_TINY), false, Vec::new()))
        } else if word == "MEDIUMTEXT" {
            Ok((ColumnType::Text, 0, Some(LOB_MEDIUM), false, Vec::new()))
        } else if word == "LONGTEXT" {
            Ok((ColumnType::Text, 0, Some(LOB_LONG), false, Vec::new()))
        } else if word == "JSON" {
            Ok((ColumnType::Json, 0, None, false, Vec::new()))
        } else if word == "BLOB" {
            let class = self.parse_lob_length("BLOB", 1)?;
            Ok((ColumnType::Blob, 0, Some(class), false, Vec::new()))
        } else if word == "TINYBLOB" {
            Ok((ColumnType::Blob, 0, Some(LOB_TINY), false, Vec::new()))
        } else if word == "MEDIUMBLOB" {
            Ok((ColumnType::Blob, 0, Some(LOB_MEDIUM), false, Vec::new()))
        } else if word == "LONGBLOB" {
            Ok((ColumnType::Blob, 0, Some(LOB_LONG), false, Vec::new()))
        } else if word == "VARBINARY" {
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let tok = self.expect_kind("positive integer length", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(raw_len) = tok.kind else {
                unreachable!();
            };
            if raw_len == 0 || raw_len > 65_535 {
                return Err(SqlError::syntax(
                    format!("Invalid VARBINARY length {raw_len}; expected 1..=65535"),
                    Some(tok.span),
                ));
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            Ok((
                ColumnType::VarBinary(raw_len as u32),
                0,
                None,
                false,
                Vec::new(),
            ))
        } else if word == "BINARY" {
            let len = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("positive integer length", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(raw_len) = tok.kind else {
                    unreachable!();
                };
                if raw_len == 0 || raw_len > 255 {
                    return Err(SqlError::syntax(
                        format!("Invalid BINARY length {raw_len}; expected 1..=255"),
                        Some(tok.span),
                    ));
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                raw_len as u32
            } else {
                1
            };
            Ok((ColumnType::Binary(len), 0, None, false, Vec::new()))
        } else {
            Err(SqlError::syntax(
                format!(
                    "Unsupported or unknown column type near line {} column {}",
                    self.current.span.line, self.current.span.column
                ),
                Some(self.current.span),
            ))
        }
    }

    fn parse_insert(&mut self, initial_mode: InsertMode) -> Result<InsertStmt<'a>, SqlError> {
        let replace = initial_mode == InsertMode::Replace;
        self.expect_kw(if replace { "REPLACE" } else { "INSERT" })?;
        let delayed = self.consume_kw("DELAYED")?;
        if !delayed && !self.consume_kw("LOW_PRIORITY")? && !replace {
            let _ = self.consume_kw("HIGH_PRIORITY")?;
        }
        let mode = if replace {
            InsertMode::Replace
        } else if self.consume_kw("IGNORE")? {
            InsertMode::Ignore
        } else {
            InsertMode::Normal
        };
        let _ = self.consume_kw("INTO")?;
        let table = self.parse_qualified_table()?;
        self.reject_partition_clause()?;

        let is_paren_query = if matches!(self.current.kind, TokenKind::LParen) {
            match self.peek()?.kind {
                TokenKind::LParen => true,
                TokenKind::Word(w) => self.word_starts_query(w),
                _ => false,
            }
        } else {
            false
        };
        let columns = if matches!(self.current.kind, TokenKind::LParen) && !is_paren_query {
            if matches!(self.peek()?.kind, TokenKind::RParen) {
                self.advance()?;
                self.advance()?;
                Vec::new()
            } else {
                self.parse_ident_list_parens()?
            }
        } else {
            Vec::new()
        };
        if columns.is_empty() && self.is_kw("SET") {
            return self.parse_insert_set(mode, table, delayed);
        }

        let mut row_columns = Vec::new();
        // `VALUES` may also start `VALUES ROW(...)`, which reads the same here.
        let (source, row_alias) = if self.consume_kw("VALUES")? || self.consume_kw("VALUE")? {
            let mut rows = Vec::with_capacity(1);
            loop {
                // `VALUES ROW(...)` means the same as `VALUES (...)`.
                if self.is_kw("ROW") {
                    self.advance()?;
                }
                self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
                let mut values = Vec::with_capacity(columns.len().max(2));
                // `VALUES ()` is a row of defaults.
                while !matches!(self.current.kind, TokenKind::RParen) {
                    let val = if self.is_kw("DEFAULT")
                        && matches!(self.peek()?.kind, TokenKind::Comma | TokenKind::RParen)
                    {
                        let tok = self.advance()?;
                        Expr {
                            kind: ExprKind::DefaultVal,
                            span: tok.span,
                        }
                    } else {
                        self.parse_expr()?
                    };
                    values.push(val);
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
            let row_alias = self.parse_row_alias(mode, &mut row_columns)?;
            (InsertSource::Values(rows), row_alias)
        } else if self.at_query_start() || matches!(self.current.kind, TokenKind::LParen) {
            let query = self.parse_query_body()?;
            (InsertSource::Query(Box::new(query)), None)
        } else {
            return Err(self.unexpected_token("VALUES, SELECT, or WITH"));
        };

        let on_duplicate = self.parse_on_duplicate(mode)?;

        Ok(InsertStmt {
            mode,
            table,
            columns,
            source,
            row_alias,
            row_columns,
            delayed,
            on_duplicate,
        })
    }

    /// `INSERT ... SET a = 1, b = DEFAULT`, which is one `VALUES` row.
    fn parse_insert_set(
        &mut self,
        mode: InsertMode,
        table: QualifiedTable<'a>,
        delayed: bool,
    ) -> Result<InsertStmt<'a>, SqlError> {
        self.expect_kw("SET")?;
        let mut columns = Vec::new();
        let mut values = Vec::new();
        loop {
            let mut column = self.parse_ident()?;
            while matches!(self.current.kind, TokenKind::Dot) {
                self.advance()?;
                column = self.parse_ident()?;
            }
            self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
            columns.push(column);
            values.push(self.parse_value_or_default()?);
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        let mut row_columns = Vec::new();
        let row_alias = self.parse_row_alias(mode, &mut row_columns)?;
        let on_duplicate = self.parse_on_duplicate(mode)?;
        Ok(InsertStmt {
            mode,
            table,
            columns,
            source: InsertSource::Values(vec![values]),
            row_alias,
            row_columns,
            delayed,
            on_duplicate,
        })
    }

    /// `AS alias [(column, ...)]` after the rows of an `INSERT`.
    fn parse_row_alias(
        &mut self,
        mode: InsertMode,
        columns: &mut Vec<Ident<'a>>,
    ) -> Result<Option<Ident<'a>>, SqlError> {
        if mode == InsertMode::Replace || !self.consume_kw("AS")? {
            return Ok(None);
        }
        let alias = self.parse_ident()?;
        if matches!(self.current.kind, TokenKind::LParen) {
            *columns = self.parse_ident_list_parens()?;
        }
        Ok(Some(alias))
    }

    /// No table is partitioned, so naming partitions of one is MySQL's error 1747.
    fn reject_partition_clause(&mut self) -> Result<(), SqlError> {
        if self.is_kw("PARTITION") && matches!(self.peek()?.kind, TokenKind::LParen) {
            return Err(SqlError::new(
                crate::error::ErrorCategory::Unsupported,
                1747,
                "HY000",
                "PARTITION () clause on non partitioned table",
                Some(self.current.span),
            ));
        }
        Ok(())
    }

    fn parse_value_or_default(&mut self) -> Result<Expr<'a>, SqlError> {
        if self.is_kw("DEFAULT") && !matches!(self.peek()?.kind, TokenKind::LParen) {
            let tok = self.advance()?;
            Ok(Expr {
                kind: ExprKind::DefaultVal,
                span: tok.span,
            })
        } else {
            self.parse_expr()
        }
    }

    fn parse_on_duplicate(&mut self, mode: InsertMode) -> Result<Vec<Assignment<'a>>, SqlError> {
        let mut on_duplicate = Vec::new();
        if mode != InsertMode::Replace && self.consume_kw("ON")? {
            self.expect_kw("DUPLICATE")?;
            self.expect_kw("KEY")?;
            self.expect_kw("UPDATE")?;
            loop {
                let mut table = None;
                let mut column = self.parse_ident()?;
                while matches!(self.current.kind, TokenKind::Dot) {
                    self.advance()?;
                    table = Some(column);
                    column = self.parse_ident()?;
                }
                self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
                let value =
                    if self.is_kw("DEFAULT") && !matches!(self.peek()?.kind, TokenKind::LParen) {
                        let tok = self.advance()?;
                        Expr {
                            kind: ExprKind::DefaultVal,
                            span: tok.span,
                        }
                    } else {
                        self.parse_expr()?
                    };
                on_duplicate.push(Assignment {
                    table,
                    column,
                    value,
                });
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
        }

        Ok(on_duplicate)
    }

    fn parse_update(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("UPDATE")?;
        let _ = self.consume_kw("LOW_PRIORITY")?;
        let ignore = self.consume_kw("IGNORE")?;
        let from = self.parse_table_ref()?;
        let joins = self.parse_joins()?;
        self.expect_kw("SET")?;

        let mut assignments = Vec::with_capacity(2);
        loop {
            let first = self.parse_ident()?;
            let (table, column) = if matches!(self.current.kind, TokenKind::Dot) {
                self.advance()?;
                let col = self.parse_ident()?;
                (Some(first), col)
            } else {
                (None, first)
            };
            self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
            let value = if self.is_kw("DEFAULT") && !matches!(self.peek()?.kind, TokenKind::LParen)
            {
                let tok = self.advance()?;
                Expr {
                    kind: ExprKind::DefaultVal,
                    span: tok.span,
                }
            } else {
                self.parse_expr()?
            };
            assignments.push(Assignment {
                table,
                column,
                value,
            });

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
        let order_by = self.parse_dml_order_by_clause()?;
        let limit_span = self.current.span;
        let limit = if self.consume_kw("LIMIT")? {
            Some(self.parse_limit_param("LIMIT")?)
        } else {
            None
        };

        if !joins.is_empty() || matches!(from.source, TableSource::Derived(_)) {
            if !order_by.is_empty() {
                return Err(SqlError::incorrect_usage(
                    "UPDATE",
                    "ORDER BY",
                    Some(order_by[0].expr.span),
                ));
            }
            if limit.is_some() {
                return Err(SqlError::incorrect_usage(
                    "UPDATE",
                    "LIMIT",
                    Some(limit_span),
                ));
            }
            return Ok(Statement::MultiUpdate(Box::new(MultiUpdateStmt {
                ignore,
                from,
                joins,
                assignments,
                where_clause,
            })));
        }

        let TableSource::Named { schema, name } = from.source else {
            unreachable!();
        };
        Ok(Statement::Update(Box::new(UpdateStmt {
            ignore,
            table: QualifiedTable {
                schema,
                table: name,
            },
            alias: from.alias,
            assignments,
            where_clause,
            order_by,
            limit,
        })))
    }

    fn parse_delete_target_ident(&mut self) -> Result<(MultiDeleteTarget<'a>, bool), SqlError> {
        let first = self.parse_ident()?;
        let mut schema = None;
        let mut name = first;
        let mut had_star = false;
        if matches!(self.current.kind, TokenKind::Dot) {
            self.advance()?;
            if matches!(self.current.kind, TokenKind::Star) {
                self.advance()?;
                had_star = true;
            } else {
                let second = self.parse_ident()?;
                schema = Some(name);
                name = second;
                if matches!(self.current.kind, TokenKind::Dot) {
                    self.advance()?;
                    self.expect_kind("'*'", |k| matches!(k, TokenKind::Star))?;
                    had_star = true;
                }
            }
        }
        Ok((MultiDeleteTarget { schema, name }, had_star))
    }

    fn parse_delete(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("DELETE")?;
        let mut ignore = false;
        loop {
            if self.consume_kw("IGNORE")? {
                ignore = true;
            } else if !self.consume_kw("LOW_PRIORITY")? && !self.consume_kw("QUICK")? {
                break;
            }
        }
        if self.consume_kw("FROM")? {
            let (first, had_star) = self.parse_delete_target_ident()?;
            if had_star || matches!(self.current.kind, TokenKind::Comma) || self.is_kw("USING") {
                let mut targets = vec![first];
                while matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                    let (t, _) = self.parse_delete_target_ident()?;
                    targets.push(t);
                }
                self.expect_kw("USING")?;
                let from = self.parse_table_ref()?;
                let joins = self.parse_joins()?;
                let where_clause = if self.consume_kw("WHERE")? {
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                return Ok(Statement::MultiDelete(Box::new(MultiDeleteStmt {
                    ignore,
                    targets,
                    from,
                    joins,
                    where_clause,
                })));
            }

            self.reject_partition_clause()?;
            let alias = self.try_parse_optional_alias()?;
            let where_clause = if self.consume_kw("WHERE")? {
                Some(self.parse_expr()?)
            } else {
                None
            };
            let order_by = self.parse_dml_order_by_clause()?;
            let limit = if self.consume_kw("LIMIT")? {
                Some(self.parse_limit_param("LIMIT")?)
            } else {
                None
            };
            if let Some(alias) = alias {
                return Ok(dml::aliased_delete(
                    ignore,
                    first,
                    alias,
                    where_clause,
                    order_by,
                    limit,
                ));
            }
            Ok(Statement::Delete(Box::new(DeleteStmt {
                ignore,
                table: QualifiedTable {
                    schema: first.schema,
                    table: first.name,
                },
                where_clause,
                order_by,
                limit,
            })))
        } else {
            // Form 1: `DELETE t1 [.*] [, t2 [.*] ...] FROM table_refs [WHERE ...]`
            let mut targets = Vec::with_capacity(2);
            loop {
                let (t, _) = self.parse_delete_target_ident()?;
                targets.push(t);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            self.expect_kw("FROM")?;
            let from = self.parse_table_ref()?;
            let joins = self.parse_joins()?;
            let where_clause = if self.consume_kw("WHERE")? {
                Some(self.parse_expr()?)
            } else {
                None
            };
            Ok(Statement::MultiDelete(Box::new(MultiDeleteStmt {
                ignore,
                targets,
                from,
                joins,
                where_clause,
            })))
        }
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

    fn parse_user_var_name(&mut self) -> Result<(Cow<'a, str>, Span), SqlError> {
        let at_tok = self.expect_kind("'@'", |k| matches!(k, TokenKind::At))?;
        let (name, end_span) = match &self.current.kind {
            TokenKind::Word(_) => {
                let tok = self.advance()?;
                let TokenKind::Word(w) = tok.kind else {
                    unreachable!();
                };
                (Cow::Borrowed(w), tok.span)
            }
            TokenKind::QuotedIdent(_) => {
                let tok = self.advance()?;
                let TokenKind::QuotedIdent(s) = tok.kind else {
                    unreachable!();
                };
                (s, tok.span)
            }
            TokenKind::StrLit(_) => {
                let tok = self.advance()?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                if s.is_empty() {
                    return Err(SqlError::syntax(
                        "User variable name must not be empty",
                        Some(tok.span),
                    ));
                }
                (s, tok.span)
            }
            _ => return Err(self.unexpected_token("user variable name after '@'")),
        };
        Ok((
            name,
            Span::new(
                at_tok.span.start,
                end_span.end,
                at_tok.span.line,
                at_tok.span.column,
            ),
        ))
    }

    fn parse_set(&mut self) -> Result<SetStmt<'a>, SqlError> {
        self.expect_kw("SET")?;

        if self.consume_kw("NAMES")? {
            let (charset, cs_span) = self.parse_word_or_str("character set name")?;
            let collation = if self.consume_kw("COLLATE")? {
                let (coll, _) = self.parse_word_or_str("collation name")?;
                Some(coll)
            } else {
                None
            };
            if !matches!(self.current.kind, TokenKind::Comma) {
                return Ok(SetStmt::Names {
                    charset,
                    collation,
                    span: cs_span,
                    character_set: false,
                });
            }
            self.advance()?;
            let mut assignments = names_assignments(charset, collation, cs_span);
            self.parse_set_assignments(&mut assignments)?;
            return Ok(SetStmt::Assignments(assignments));
        }

        if self.is_kw("CHARACTER")
            && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("SET"))
        {
            self.advance()?; // CHARACTER
            self.advance()?; // SET
            let (charset, cs_span) = self.parse_word_or_str("character set name")?;
            return Ok(SetStmt::Names {
                charset,
                collation: None,
                span: cs_span,
                character_set: true,
            });
        }
        if self.is_kw("CHARSET") && !matches!(self.peek()?.kind, TokenKind::Eq | TokenKind::ColonEq)
        {
            self.advance()?; // CHARSET
            let (charset, cs_span) = self.parse_word_or_str("character set name")?;
            return Ok(SetStmt::Names {
                charset,
                collation: None,
                span: cs_span,
                character_set: true,
            });
        }

        if self.is_kw("TRANSACTION")
            || ((self.is_kw("SESSION") || self.is_kw("LOCAL") || self.is_kw("GLOBAL"))
                && matches!(
                    self.peek()?.kind,
                    TokenKind::Word(w) if w.eq_ignore_ascii_case("TRANSACTION")
                ))
        {
            return self.parse_set_transaction();
        }

        let mut assignments = Vec::with_capacity(2);
        self.parse_set_assignments(&mut assignments)?;
        Ok(SetStmt::Assignments(assignments))
    }

    fn parse_set_assignments(
        &mut self,
        assignments: &mut Vec<SetAssignment<'a>>,
    ) -> Result<(), SqlError> {
        // MySQL 8.4: `GLOBAL` / `PERSIST` / `PERSIST_ONLY` / `SESSION` / `LOCAL` keyword scope
        // carries forward to subsequent unqualified bare system-variable assignments until
        // overridden by another scope keyword.
        let mut default_scope = SetScope::Session;
        loop {
            if self.is_kw("NAMES")
                && !matches!(self.peek()?.kind, TokenKind::Eq | TokenKind::ColonEq)
            {
                let span = self.current.span;
                self.advance()?;
                let (charset, _) = self.parse_word_or_str("character set name")?;
                let collation = if self.consume_kw("COLLATE")? {
                    Some(self.parse_word_or_str("collation name")?.0)
                } else {
                    None
                };
                assignments.extend(names_assignments(charset, collation, span));
            } else {
                assignments.push(self.parse_set_assignment_item(&mut default_scope)?);
            }
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                return Ok(());
            }
        }
    }

    fn parse_set_transaction(&mut self) -> Result<SetStmt<'a>, SqlError> {
        let span = self.current.span;
        let scope = if self.consume_kw("GLOBAL")? {
            Some(SetScope::Global)
        } else if self.consume_kw("SESSION")? || self.consume_kw("LOCAL")? {
            Some(SetScope::Session)
        } else {
            None
        };
        self.expect_kw("TRANSACTION")?;
        let (mut isolation, mut read_only) = (None, None);
        loop {
            if isolation.is_none() && self.consume_kw("ISOLATION")? {
                self.expect_kw("LEVEL")?;
                let level = if self.consume_kw("REPEATABLE")? {
                    self.expect_kw("READ")?;
                    "REPEATABLE READ"
                } else if self.consume_kw("READ")? {
                    if self.consume_kw("COMMITTED")? {
                        "READ COMMITTED"
                    } else if self.consume_kw("UNCOMMITTED")? {
                        "READ UNCOMMITTED"
                    } else {
                        return Err(self.unexpected_token("COMMITTED or UNCOMMITTED"));
                    }
                } else if self.consume_kw("SERIALIZABLE")? {
                    "SERIALIZABLE"
                } else {
                    return Err(self.unexpected_token("isolation level"));
                };
                isolation = Some(level.to_owned());
            } else if read_only.is_none() && self.consume_kw("READ")? {
                if self.consume_kw("ONLY")? {
                    read_only = Some(true);
                } else {
                    self.expect_kw("WRITE")?;
                    read_only = Some(false);
                }
            } else {
                return Err(self.unexpected_token("ISOLATION LEVEL, READ ONLY or READ WRITE"));
            }
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        Ok(SetStmt::Transaction {
            scope,
            isolation,
            read_only,
            span,
        })
    }

    fn parse_set_assignment_item(
        &mut self,
        default_scope: &mut SetScope,
    ) -> Result<SetAssignment<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::At) {
            let (name, var_span) = self.parse_user_var_name()?;
            if matches!(self.current.kind, TokenKind::Eq | TokenKind::ColonEq) {
                self.advance()?;
            } else {
                return Err(self.unexpected_token("'=' or ':='"));
            }
            let expr = self.parse_expr()?;
            let span = Span::new(
                var_span.start,
                expr.span.end,
                var_span.line,
                var_span.column,
            );
            return Ok(SetAssignment {
                target: SetAssignmentTarget::UserVar(name),
                value: SetAssignmentValue::Expr(expr),
                span,
            });
        }

        // Block O / N1: `SET {GLOBAL|PERSIST|PERSIST_ONLY|SESSION|LOCAL} var = ...` carries
        // forward to later bare unqualified sysvars until another scope keyword overrides it
        // (explicit `@@` targets do not modify `default_scope`, matching MySQL 8.4).
        let kw_scope = if self.consume_kw("GLOBAL")? {
            Some(SetScope::Global)
        } else if self.consume_kw("PERSIST")? {
            Some(SetScope::Persist)
        } else if self.consume_kw("PERSIST_ONLY")? {
            Some(SetScope::PersistOnly)
        } else if self.consume_kw("SESSION")? || self.consume_kw("LOCAL")? {
            Some(SetScope::Session)
        } else {
            None
        };
        if let Some(s) = kw_scope {
            *default_scope = s;
        }
        let mut had_at_at = false;
        let mut at_at_scope = SetScope::Session;
        if matches!(self.current.kind, TokenKind::AtAt) {
            if kw_scope.is_some() {
                return Err(self.unexpected_token("system variable name"));
            }
            had_at_at = true;
            self.advance()?;
            if self.is_kw("GLOBAL") {
                self.advance()?;
                if !matches!(self.current.kind, TokenKind::Dot) {
                    return Err(self.unexpected_token("'.' after @@GLOBAL"));
                }
                self.advance()?; // '.'
                at_at_scope = SetScope::Global;
            } else if self.is_kw("PERSIST") {
                self.advance()?;
                if !matches!(self.current.kind, TokenKind::Dot) {
                    return Err(self.unexpected_token("'.' after @@PERSIST"));
                }
                self.advance()?; // '.'
                at_at_scope = SetScope::Persist;
            } else if self.is_kw("PERSIST_ONLY") {
                self.advance()?;
                if !matches!(self.current.kind, TokenKind::Dot) {
                    return Err(self.unexpected_token("'.' after @@PERSIST_ONLY"));
                }
                self.advance()?; // '.'
                at_at_scope = SetScope::PersistOnly;
            } else if (self.is_kw("SESSION") || self.is_kw("LOCAL"))
                && matches!(self.peek()?.kind, TokenKind::Dot)
            {
                self.advance()?;
                self.advance()?; // '.'
            }
        }

        let (var_name, var_span) = match &self.current.kind {
            TokenKind::Word(_) => {
                let tok = self.advance()?;
                let TokenKind::Word(w) = tok.kind else {
                    unreachable!();
                };
                (Cow::Borrowed(w), tok.span)
            }
            TokenKind::QuotedIdent(_) => {
                let tok = self.advance()?;
                let TokenKind::QuotedIdent(s) = tok.kind else {
                    unreachable!();
                };
                (s, tok.span)
            }
            _ => return Err(self.unexpected_token("system variable name")),
        };

        if had_at_at && matches!(self.current.kind, TokenKind::Dot) {
            return Err(SqlError::syntax(
                format!(
                    "Unknown system variable scope '{var_name}'; expected SESSION, GLOBAL, PERSIST, or PERSIST_ONLY"
                ),
                Some(var_span),
            ));
        }

        if matches!(self.current.kind, TokenKind::Eq | TokenKind::ColonEq) {
            self.advance()?;
        } else {
            return Err(self.unexpected_token("'=' or ':='"));
        }

        let (value, val_span) =
            if self.is_kw("DEFAULT") && !matches!(self.peek()?.kind, TokenKind::LParen) {
                let tok = self.advance()?;
                (SetAssignmentValue::Default, tok.span)
            } else if let TokenKind::Word(w) = self.current.kind
                && !w.eq_ignore_ascii_case("TRUE")
                && !w.eq_ignore_ascii_case("FALSE")
                && !w.eq_ignore_ascii_case("NULL")
                && !w.eq_ignore_ascii_case("CURRENT_TIMESTAMP")
                && !w.eq_ignore_ascii_case("CURRENT_DATE")
                && !w.eq_ignore_ascii_case("CURRENT_USER")
                && matches!(
                    self.peek()?.kind,
                    TokenKind::Comma | TokenKind::Semicolon | TokenKind::Eof
                )
            {
                let tok = self.advance()?;
                let TokenKind::Word(word) = tok.kind else {
                    unreachable!();
                };
                (SetAssignmentValue::Ident(Cow::Borrowed(word)), tok.span)
            } else if matches!(self.current.kind, TokenKind::StrLit(_))
                && matches!(self.peek()?.kind, TokenKind::StrLit(_))
            {
                let span = self.current.span;
                let mut joined = String::new();
                while matches!(self.current.kind, TokenKind::StrLit(_)) {
                    if let TokenKind::StrLit(part) = self.advance()?.kind {
                        joined.push_str(&part);
                    }
                }
                let kind = ExprKind::StrLit(Cow::Owned(joined));
                (SetAssignmentValue::Expr(Expr { kind, span }), span)
            } else {
                let expr = self.parse_expr()?;
                let sp = expr.span;
                (SetAssignmentValue::Expr(expr), sp)
            };

        let scope = if had_at_at {
            at_at_scope
        } else {
            kw_scope.unwrap_or(*default_scope)
        };
        Ok(SetAssignment {
            target: SetAssignmentTarget::SysVar {
                name: var_name,
                scope,
            },
            value,
            span: Span::new(var_span.start, val_span.end, var_span.line, var_span.column),
        })
    }

    fn parse_show(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("SHOW")?;
        let show = match self.parse_show_extra()? {
            Some(show) => show,
            None => self.parse_show_body()?,
        };
        let filterable = matches!(
            show,
            Statement::ShowCollation { like: None }
                | Statement::ShowCharset { like: None }
                | Statement::DescribeTable { like: None, .. }
                | Statement::ShowIndexes { .. }
                | Statement::ShowDatabases { like: None }
                | Statement::ShowVariables { like: None, .. }
                | Statement::ShowStatus { like: None, .. }
                | Statement::ShowTableStatus { like: None, .. }
                | Statement::ShowTables { like: None, .. }
                | Statement::ShowExtra { like: None, .. }
        );
        if filterable && self.consume_kw("WHERE")? {
            let filter = self.parse_expr()?;
            return Ok(Statement::ShowWhere {
                show: Box::new(show),
                filter: Box::new(filter),
            });
        }
        Ok(show)
    }

    fn parse_show_extra(&mut self) -> Result<Option<Statement<'a>>, SqlError> {
        let kind = if self.consume_kw("ENGINES")? {
            ShowKind::Engines
        } else if self.consume_kw("STORAGE")? {
            self.expect_kw("ENGINES")?;
            ShowKind::Engines
        } else if self.consume_kw("PLUGINS")? {
            ShowKind::Plugins
        } else if self.consume_kw("PRIVILEGES")? {
            ShowKind::Privileges
        } else if self.consume_kw("EVENTS")? {
            ShowKind::Events
        } else if self.consume_kw("FUNCTION")? {
            self.expect_kw("STATUS")?;
            ShowKind::FunctionStatus
        } else if self.consume_kw("PROCEDURE")? {
            self.expect_kw("STATUS")?;
            ShowKind::ProcedureStatus
        } else if self.consume_kw("BINARY")? {
            if self.consume_kw("LOGS")? {
                ShowKind::BinaryLogs
            } else {
                self.expect_kw("LOG")?;
                self.expect_kw("STATUS")?;
                ShowKind::BinaryLogStatus
            }
        } else if self.consume_kw("OPEN")? {
            self.expect_kw("TABLES")?;
            ShowKind::OpenTables
        } else if self.consume_kw("ERRORS")? {
            ShowKind::Errors
        } else if self.is_kw("COUNT") {
            self.advance()?;
            for punct in [TokenKind::LParen, TokenKind::Star, TokenKind::RParen] {
                if self.current.kind != punct {
                    return Err(self.unexpected_token("COUNT(*)"));
                }
                self.advance()?;
            }
            if self.consume_kw("ERRORS")? {
                ShowKind::CountErrors
            } else {
                self.expect_kw("WARNINGS")?;
                ShowKind::CountWarnings
            }
        } else {
            return Ok(None);
        };
        // The database these list holds nothing of theirs, so it only has to be well formed.
        if matches!(kind, ShowKind::Events | ShowKind::OpenTables)
            && (self.consume_kw("FROM")? || self.consume_kw("IN")?)
        {
            self.parse_ident()?;
        }
        let like = self.parse_optional_like_pattern()?.map(Cow::into_owned);
        Ok(Some(Statement::ShowExtra { kind, like }))
    }

    fn parse_show_body(&mut self) -> Result<Statement<'a>, SqlError> {
        if self.consume_kw("WARNINGS")? {
            Ok(Statement::ShowWarnings)
        } else if self.consume_kw("REPLICA")? {
            self.expect_kw("STATUS")?;
            Ok(Statement::ShowReplicaStatus)
        } else if self.consume_kw("REPLICAS")? {
            Ok(Statement::ShowReplicas)
        } else if self.consume_kw("CREATE")? {
            if self.consume_kw("VIEW")? {
                let view = self.parse_qualified_table()?;
                Ok(Statement::ShowCreateView(view))
            } else if self.consume_kw("TRIGGER")? {
                let trigger = self.parse_qualified_table()?;
                Ok(Statement::ShowCreateTrigger(trigger))
            } else if self.consume_kw("DATABASE")? || self.consume_kw("SCHEMA")? {
                let db = self.parse_ident()?;
                Ok(Statement::ShowCreateDatabase(db))
            } else {
                self.expect_kw("TABLE")?;
                let table = self.parse_qualified_table()?;
                Ok(Statement::ShowCreateTable(table))
            }
        } else if self.consume_kw("TRIGGERS")? {
            self.parse_show_triggers()
        } else if self.consume_kw("COLLATION")? {
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::ShowCollation { like })
        } else if self.consume_kw("CHARSET")? {
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::ShowCharset { like })
        } else if self.consume_kw("CHARACTER")? {
            self.expect_kw("SET")?;
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::ShowCharset { like })
        } else if self.consume_kw("TABLES")? {
            let database = if self.consume_kw("FROM")? || self.consume_kw("IN")? {
                Some(self.parse_ident()?)
            } else {
                None
            };
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::ShowTables {
                full: false,
                database,
                like,
            })
        } else if self.consume_kw("DATABASES")? || self.consume_kw("SCHEMAS")? {
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::ShowDatabases { like })
        } else if self.consume_kw("PROCESSLIST")? {
            Ok(Statement::ShowProcesslist { full: false })
        } else if self.is_kw("FULL") || self.is_kw("COLUMNS") || self.is_kw("FIELDS") {
            let full = self.consume_kw("FULL")?;
            if full && self.consume_kw("TABLES")? {
                let database = if self.consume_kw("FROM")? || self.consume_kw("IN")? {
                    Some(self.parse_ident()?)
                } else {
                    None
                };
                let like = self.parse_optional_like_pattern()?;
                return Ok(Statement::ShowTables {
                    full: true,
                    database,
                    like,
                });
            }
            if full && self.consume_kw("TRIGGERS")? {
                return self.parse_show_triggers();
            }
            if full && self.consume_kw("PROCESSLIST")? {
                return Ok(Statement::ShowProcesslist { full: true });
            }
            if !(self.consume_kw("COLUMNS")? || self.consume_kw("FIELDS")?) {
                return Err(self.unexpected_token("COLUMNS, TABLES, or PROCESSLIST"));
            }
            if !(self.consume_kw("FROM")? || self.consume_kw("IN")?) {
                return Err(self.unexpected_token("FROM or IN"));
            }
            let mut table = self.parse_qualified_table()?;
            if self.consume_kw("FROM")? || self.consume_kw("IN")? {
                let db = self.parse_ident()?;
                table.schema = Some(db);
            }
            let like = self.parse_optional_like_pattern()?;
            Ok(Statement::DescribeTable { table, full, like })
        } else if self.consume_kw("INDEX")?
            || self.consume_kw("INDEXES")?
            || self.consume_kw("KEYS")?
        {
            if !(self.consume_kw("FROM")? || self.consume_kw("IN")?) {
                return Err(self.unexpected_token("FROM or IN"));
            }
            let mut table = self.parse_qualified_table()?;
            if self.consume_kw("FROM")? || self.consume_kw("IN")? {
                let db = self.parse_ident()?;
                table.schema = Some(db);
            }
            Ok(Statement::ShowIndexes { table })
        } else if self.consume_kw("GRANTS")? {
            // Stage 7:
            let for_user = if self.consume_kw("FOR")? {
                Some(self.parse_user_spec()?)
            } else {
                None
            };
            Ok(Statement::ShowGrants { for_user })
        } else if self.is_kw("VARIABLES")
            || self.is_kw("SESSION")
            || self.is_kw("GLOBAL")
            || self.is_kw("LOCAL")
            || self.is_kw("STATUS")
        {
            let global = if self.consume_kw("GLOBAL")? {
                true
            } else {
                // `LOCAL` is a MySQL alias for `SESSION`.
                let _ = self.consume_kw("SESSION")? || self.consume_kw("LOCAL")?;
                false
            };
            if self.consume_kw("VARIABLES")? {
                let like = self.parse_optional_like_pattern()?.map(Cow::into_owned);
                Ok(Statement::ShowVariables { global, like })
            } else if self.consume_kw("STATUS")? {
                // Block O: SHOW [GLOBAL|SESSION|LOCAL] STATUS [LIKE 'pattern'].
                let like = self.parse_optional_like_pattern()?.map(Cow::into_owned);
                Ok(Statement::ShowStatus { global, like })
            } else {
                Err(SqlError::unsupported(
                    "Unsupported SHOW statement; expected VARIABLES or STATUS after SESSION/GLOBAL/LOCAL",
                    Some(self.current.span),
                ))
            }
        } else if self.consume_kw("TABLE")? {
            self.expect_kw("STATUS")?;
            let database = if self.consume_kw("FROM")? || self.consume_kw("IN")? {
                Some(self.parse_ident()?)
            } else {
                None
            };
            let like = self.parse_optional_like_pattern()?.map(Cow::into_owned);
            Ok(Statement::ShowTableStatus { database, like })
        } else {
            Err(SqlError::unsupported(
                "Unsupported SHOW statement; supported: SHOW WARNINGS, SHOW CREATE TABLE, SHOW CREATE VIEW, SHOW CREATE TRIGGER, SHOW TABLES, SHOW TABLE STATUS, SHOW TRIGGERS, SHOW DATABASES, SHOW COLUMNS, SHOW INDEXES, SHOW GRANTS, SHOW VARIABLES, SHOW STATUS",
                Some(self.current.span),
            ))
        }
    }

    // Stage 7: account / grant / cancellation parsers.
    fn parse_user_part(&mut self, expected: &str) -> Result<(Cow<'a, str>, Span), SqlError> {
        match &self.current.kind {
            TokenKind::StrLit(_) => {
                let tok = self.advance()?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                Ok((s, tok.span))
            }
            TokenKind::QuotedIdent(_) => {
                let tok = self.advance()?;
                let TokenKind::QuotedIdent(s) = tok.kind else {
                    unreachable!();
                };
                Ok((s, tok.span))
            }
            TokenKind::Word(_) => {
                let tok = self.advance()?;
                let TokenKind::Word(w) = tok.kind else {
                    unreachable!();
                };
                Ok((Cow::Borrowed(w), tok.span))
            }
            _ => Err(self.unexpected_token(expected)),
        }
    }

    /// The rest of `SHOW [FULL] TRIGGERS`.
    fn parse_show_triggers(&mut self) -> Result<Statement<'a>, SqlError> {
        let database = if self.consume_kw("FROM")? || self.consume_kw("IN")? {
            Some(self.parse_ident()?)
        } else {
            None
        };
        let (like, where_clause) = if self.consume_kw("WHERE")? {
            (None, Some(self.parse_expr()?))
        } else {
            (self.parse_optional_like_pattern()?, None)
        };
        Ok(Statement::ShowTriggers {
            database,
            like,
            where_clause: where_clause.map(Box::new),
        })
    }

    fn parse_user_spec(&mut self) -> Result<UserSpec<'a>, SqlError> {
        let (username, start_span) = self.parse_user_part("username")?;
        if username.is_empty() {
            return Err(SqlError::syntax(
                "Username must not be empty",
                Some(start_span),
            ));
        }
        let mut end = start_span.end;
        let host = if matches!(self.current.kind, TokenKind::At) {
            self.advance()?;
            let (h, h_span) = self.parse_user_part("host")?;
            if h.is_empty() {
                return Err(SqlError::syntax("Host must not be empty", Some(h_span)));
            }
            end = h_span.end;
            Some(h)
        } else {
            None
        };
        Ok(UserSpec {
            username,
            host,
            span: Span::new(start_span.start, end, start_span.line, start_span.column),
        })
    }

    fn parse_identified_by_password(&mut self) -> Result<(Cow<'a, str>, Span), SqlError> {
        self.expect_kw("IDENTIFIED")?;
        if self.consume_kw("WITH")? {
            let _ = self.parse_word_or_str("authentication plugin name")?;
        }
        self.expect_kw("BY")?;
        let tok = self.expect_kind("password string literal", |k| {
            matches!(k, TokenKind::StrLit(_))
        })?;
        let TokenKind::StrLit(pw) = tok.kind else {
            unreachable!();
        };
        Ok((pw, tok.span))
    }

    fn parse_require_dn_clauses(
        &mut self,
        allow_initial_and: bool,
    ) -> Result<(Option<String>, Option<String>), SqlError> {
        let mut issuer: Option<String> = None;
        let mut subject: Option<String> = None;
        let mut need_clause = false;
        let mut first = true;
        loop {
            if self.consume_kw("AND")? {
                if need_clause || (first && !allow_initial_and) {
                    return Err(self.unexpected_token("ISSUER or SUBJECT"));
                }
                need_clause = true;
            }
            first = false;
            if self.consume_kw("ISSUER")? {
                if issuer.is_some() {
                    return Err(SqlError::syntax(
                        "Duplicate ISSUER clause in REQUIRE specification",
                        Some(self.current.span),
                    ));
                }
                let tok = self.expect_kind("issuer DN string literal", |k| {
                    matches!(k, TokenKind::StrLit(_))
                })?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                crate::auth::validate_dn_string(&s, "REQUIRE ISSUER")
                    .map_err(|msg| SqlError::syntax(msg, Some(tok.span)))?;
                issuer = Some(s.into_owned());
                need_clause = false;
            } else if self.consume_kw("SUBJECT")? {
                if subject.is_some() {
                    return Err(SqlError::syntax(
                        "Duplicate SUBJECT clause in REQUIRE specification",
                        Some(self.current.span),
                    ));
                }
                let tok = self.expect_kind("subject DN string literal", |k| {
                    matches!(k, TokenKind::StrLit(_))
                })?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                crate::auth::validate_dn_string(&s, "REQUIRE SUBJECT")
                    .map_err(|msg| SqlError::syntax(msg, Some(tok.span)))?;
                subject = Some(s.into_owned());
                need_clause = false;
            } else if need_clause {
                return Err(self.unexpected_token("ISSUER or SUBJECT"));
            } else {
                break;
            }
        }
        Ok((issuer, subject))
    }

    fn parse_optional_require_tls(&mut self) -> Result<Option<crate::ast::RequireTls>, SqlError> {
        if !self.consume_kw("REQUIRE")? {
            return Ok(None);
        }
        if self.consume_kw("NONE")? {
            return Ok(Some(crate::ast::RequireTls::None));
        }
        if self.consume_kw("SSL")? {
            return Ok(Some(crate::ast::RequireTls::Ssl));
        }
        if self.consume_kw("X509")? {
            let (issuer, subject) = self.parse_require_dn_clauses(true)?;
            return Ok(Some(crate::ast::RequireTls::X509 { issuer, subject }));
        }
        if self.is_kw("ISSUER") || self.is_kw("SUBJECT") {
            let (issuer, subject) = self.parse_require_dn_clauses(false)?;
            return Ok(Some(crate::ast::RequireTls::X509 { issuer, subject }));
        }
        Err(self.unexpected_token("NONE, SSL, X509, ISSUER, or SUBJECT"))
    }

    fn parse_create_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        let if_not_exists = if self.consume_kw("IF")? {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let user = self.parse_user_spec()?;
        let (password, password_span) = self.parse_identified_by_password()?;
        let require_tls = self
            .parse_optional_require_tls()?
            .unwrap_or(crate::ast::RequireTls::None);
        Ok(Statement::CreateUser {
            if_not_exists,
            user,
            password,
            password_span,
            require_tls,
        })
    }

    fn parse_alter_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        let if_exists = if self.consume_kw("IF")? {
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let user = self.parse_user_spec()?;
        let (password, password_span) = if self.is_kw("IDENTIFIED") {
            let (pw, sp) = self.parse_identified_by_password()?;
            (Some(pw), Some(sp))
        } else {
            (None, None)
        };
        let require_tls = self.parse_optional_require_tls()?;
        if password.is_none() && require_tls.is_none() {
            return Err(self.unexpected_token("IDENTIFIED or REQUIRE"));
        }
        Ok(Statement::AlterUser {
            if_exists,
            user,
            password,
            password_span,
            require_tls,
        })
    }

    fn parse_drop_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        let if_exists = if self.consume_kw("IF")? {
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let user = self.parse_user_spec()?;
        Ok(Statement::DropUser { if_exists, user })
    }

    fn parse_privilege_list(&mut self) -> Result<Vec<PrivilegeKind>, SqlError> {
        let mut privs = Vec::new();
        loop {
            let p = if self.consume_kw("ALL")? {
                let _ = self.consume_kw("PRIVILEGES")?;
                PrivilegeKind::All
            } else if self.consume_kw("SELECT")? {
                PrivilegeKind::Select
            } else if self.consume_kw("INSERT")? {
                PrivilegeKind::Insert
            } else if self.consume_kw("UPDATE")? {
                PrivilegeKind::Update
            } else if self.consume_kw("DELETE")? {
                PrivilegeKind::Delete
            } else if self.consume_kw("CREATE")? {
                if self.consume_kw("TEMPORARY")? {
                    self.expect_kw("TABLES")?;
                    PrivilegeKind::CreateTemporaryTables
                } else {
                    PrivilegeKind::Create
                }
            } else if self.consume_kw("ALTER")? {
                PrivilegeKind::Alter
            } else if self.consume_kw("DROP")? {
                PrivilegeKind::Drop
            } else if self.consume_kw("INDEX")? {
                PrivilegeKind::Index
            } else if self.consume_kw("USAGE")? {
                PrivilegeKind::Usage
            } else if self.consume_kw("SUPER")? {
                PrivilegeKind::Super
            } else if self.consume_kw("SHUTDOWN")? {
                PrivilegeKind::Shutdown
            } else if self.consume_kw("TRIGGER")? {
                PrivilegeKind::Trigger
            } else if self.consume_kw("REPLICATION")? {
                if self.consume_kw("SLAVE")? {
                    PrivilegeKind::ReplicationSlave
                } else if self.consume_kw("CLIENT")? {
                    PrivilegeKind::ReplicationClient
                } else {
                    return Err(self.unexpected_token("SLAVE or CLIENT"));
                }
            } else if self.consume_kw("GRANT")? {
                self.expect_kw("OPTION")?;
                PrivilegeKind::GrantOption
            } else {
                return Err(self.unexpected_token(
                    "privilege name (ALL, SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, USAGE, SUPER, REPLICATION SLAVE, REPLICATION CLIENT)",
                ));
            };
            privs.push(p);
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        Ok(privs)
    }

    fn parse_grant_target(&mut self) -> Result<GrantTarget<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::Star) {
            let start = self.advance()?.span;
            self.expect_kind("'.'", |k| matches!(k, TokenKind::Dot))?;
            let star2 = self.expect_kind("'*'", |k| matches!(k, TokenKind::Star))?;
            return Ok(GrantTarget {
                database: None,
                table: None,
                span: Span::new(start.start, star2.span.end, start.line, start.column),
            });
        }
        let first = self.parse_ident()?;
        if matches!(self.current.kind, TokenKind::Dot) {
            self.advance()?;
            if matches!(self.current.kind, TokenKind::Star) {
                let star = self.advance()?;
                Ok(GrantTarget {
                    database: Some(first.name),
                    table: None,
                    span: Span::new(
                        first.span.start,
                        star.span.end,
                        first.span.line,
                        first.span.column,
                    ),
                })
            } else {
                let tbl = self.parse_ident()?;
                Ok(GrantTarget {
                    database: Some(first.name),
                    table: Some(tbl.name),
                    span: Span::new(
                        first.span.start,
                        tbl.span.end,
                        first.span.line,
                        first.span.column,
                    ),
                })
            }
        } else {
            Ok(GrantTarget {
                database: None,
                table: Some(first.name),
                span: first.span,
            })
        }
    }

    fn parse_grant(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("GRANT")?;
        let privileges = self.parse_privilege_list()?;
        self.expect_kw("ON")?;
        let target = self.parse_grant_target()?;
        self.expect_kw("TO")?;
        let user = self.parse_user_spec()?;
        let with_grant_option = if self.consume_kw("WITH")? {
            self.expect_kw("GRANT")?;
            self.expect_kw("OPTION")?;
            true
        } else {
            false
        };
        Ok(Statement::Grant {
            privileges,
            target,
            user,
            with_grant_option,
        })
    }

    fn parse_revoke(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("REVOKE")?;
        let privileges = self.parse_privilege_list()?;
        self.expect_kw("ON")?;
        let target = self.parse_grant_target()?;
        self.expect_kw("FROM")?;
        let user = self.parse_user_spec()?;
        Ok(Statement::Revoke {
            privileges,
            target,
            user,
        })
    }

    fn parse_kill(&mut self) -> Result<Statement<'a>, SqlError> {
        let start = self.expect_kw("KILL")?;
        let is_query = if self.consume_kw("QUERY")? {
            true
        } else {
            let _ = self.consume_kw("CONNECTION")?;
            false
        };
        let target = self.parse_expr()?;
        let span = Span::new(start.start, target.span.end, start.line, start.column);
        if is_query {
            Ok(Statement::KillQuery {
                connection_id: Box::new(target),
                span,
            })
        } else {
            Ok(Statement::KillConnection {
                connection_id: Box::new(target),
                span,
            })
        }
    }

    fn parse_backup(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("BACKUP")?;
        self.expect_kw("DATABASE")?;
        self.expect_kw("TO")?;
        let tok = self.expect_kind("backup directory string literal", |k| {
            matches!(k, TokenKind::StrLit(_))
        })?;
        let TokenKind::StrLit(dir) = tok.kind else {
            unreachable!();
        };
        Ok(Statement::BackupDatabase {
            output_dir: dir.into_owned(),
        })
    }

    fn parse_reset_persist(&mut self) -> Result<Statement<'a>, SqlError> {
        let reset_span = self.expect_kw("RESET")?;
        if !self.consume_kw("PERSIST")? {
            return Err(SqlError::unsupported(
                "Only RESET PERSIST is supported",
                Some(self.current.span),
            ));
        }
        let if_exists = if self.consume_kw("IF")? {
            self.expect_kw("EXISTS")?;
            true
        } else {
            false
        };
        let (var_name, end_span) = match &self.current.kind {
            TokenKind::Word(_) => {
                let tok = self.advance()?;
                let TokenKind::Word(w) = tok.kind else {
                    unreachable!();
                };
                (Some(Cow::Borrowed(w)), tok.span)
            }
            TokenKind::QuotedIdent(_) => {
                let tok = self.advance()?;
                let TokenKind::QuotedIdent(s) = tok.kind else {
                    unreachable!();
                };
                (Some(s), tok.span)
            }
            _ => {
                if if_exists {
                    return Err(self.unexpected_token("system variable name after IF EXISTS"));
                }
                (None, reset_span)
            }
        };
        Ok(Statement::ResetPersist {
            var_name,
            if_exists,
            span: Span::new(
                reset_span.start,
                end_span.end,
                reset_span.line,
                reset_span.column,
            ),
        })
    }

    fn parse_load_data(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("LOAD")?;
        self.expect_kw("DATA")?;
        let _ = self.consume_kw("LOW_PRIORITY")? || self.consume_kw("CONCURRENT")?;
        let local = self.consume_kw("LOCAL")?;
        self.expect_kw("INFILE")?;
        let file_tok = self.expect_kind("file name string literal", |k| {
            matches!(k, TokenKind::StrLit(_))
        })?;
        let file_name_span = file_tok.span;
        let TokenKind::StrLit(file_name) = file_tok.kind else {
            unreachable!();
        };

        let duplicate_mode = if self.consume_kw("REPLACE")? {
            LoadDataDuplicateMode::Replace
        } else if self.consume_kw("IGNORE")? {
            LoadDataDuplicateMode::Ignore
        } else {
            LoadDataDuplicateMode::Default
        };

        self.expect_kw("INTO")?;
        self.expect_kw("TABLE")?;
        let table = self.parse_qualified_table()?;

        let charset = if self.consume_kw("CHARACTER")? {
            self.expect_kw("SET")?;
            let (cs, _) = self.parse_word_or_str("character set name")?;
            Some(cs)
        } else {
            None
        };

        let IntoFile {
            fields_terminated_by,
            fields_enclosed_by,
            fields_optionally_enclosed,
            fields_escaped_by,
            lines_starting_by,
            lines_terminated_by,
            ..
        } = self.parse_file_layout()?;

        let mut ignore_lines = 0u64;
        if self.consume_kw("IGNORE")? {
            let tok = self.expect_kind("non-negative integer line count", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(n) = tok.kind else {
                unreachable!();
            };
            ignore_lines = u64::try_from(n).map_err(|_| {
                SqlError::scalar_out_of_range("IGNORE line count out of range", Some(tok.span))
            })?;
            if !(self.consume_kw("LINES")? || self.consume_kw("ROWS")?) {
                return Err(self.unexpected_token("LINES or ROWS"));
            }
        }

        let mut targets = Vec::new();
        if matches!(self.current.kind, TokenKind::LParen) {
            self.advance()?;
            if matches!(self.current.kind, TokenKind::RParen) {
                return Err(self.unexpected_token("column name or @user_variable"));
            }
            loop {
                if matches!(self.current.kind, TokenKind::At) {
                    let (name, span) = self.parse_user_var_name()?;
                    targets.push(LoadDataTarget::UserVar(name, span));
                } else {
                    targets.push(LoadDataTarget::Column(self.parse_ident()?));
                }
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        }

        let mut set_assignments = Vec::new();
        if self.consume_kw("SET")? {
            loop {
                let col = self.parse_ident()?;
                self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
                let value =
                    if self.is_kw("DEFAULT") && !matches!(self.peek()?.kind, TokenKind::LParen) {
                        let tok = self.advance()?;
                        Expr {
                            kind: ExprKind::DefaultVal,
                            span: tok.span,
                        }
                    } else {
                        self.parse_expr()?
                    };
                set_assignments.push(Assignment {
                    table: None,
                    column: col,
                    value,
                });
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
        }

        Ok(Statement::LoadData(Box::new(LoadDataStmt {
            local,
            file_name: file_name.into_owned(),
            file_name_span,
            duplicate_mode,
            table,
            charset,
            fields_terminated_by,
            fields_enclosed_by,
            fields_optionally_enclosed,
            fields_escaped_by,
            lines_starting_by,
            lines_terminated_by,
            ignore_lines,
            targets,
            set_assignments,
        })))
    }

    /// `FIELDS ...` and `LINES ...` of `LOAD DATA` and `SELECT ... INTO OUTFILE`.
    fn parse_file_layout(&mut self) -> Result<IntoFile<'a>, SqlError> {
        let mut fields_terminated_by = "\t".to_owned();
        let mut fields_enclosed_by = String::new();
        let mut fields_optionally_enclosed = false;
        let mut fields_escaped_by = "\\".to_owned();
        if self.consume_kw("FIELDS")? || self.consume_kw("COLUMNS")? {
            let mut matched_any = false;
            loop {
                if self.consume_kw("TERMINATED")? {
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("FIELDS TERMINATED BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    fields_terminated_by = s.into_owned();
                    matched_any = true;
                } else if self.consume_kw("OPTIONALLY")? {
                    self.expect_kw("ENCLOSED")?;
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("ENCLOSED BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    fields_enclosed_by = s.into_owned();
                    fields_optionally_enclosed = true;
                    matched_any = true;
                } else if self.consume_kw("ENCLOSED")? {
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("ENCLOSED BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    fields_enclosed_by = s.into_owned();
                    fields_optionally_enclosed = false;
                    matched_any = true;
                } else if self.consume_kw("ESCAPED")? {
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("ESCAPED BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    fields_escaped_by = s.into_owned();
                    matched_any = true;
                } else {
                    break;
                }
            }
            if !matched_any {
                return Err(
                    self.unexpected_token("TERMINATED BY, [OPTIONALLY] ENCLOSED BY, or ESCAPED BY")
                );
            }
        }

        let mut lines_starting_by = String::new();
        let mut lines_terminated_by = "\n".to_owned();
        if self.consume_kw("LINES")? {
            let mut matched_any = false;
            loop {
                if self.consume_kw("STARTING")? {
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("LINES STARTING BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    lines_starting_by = s.into_owned();
                    matched_any = true;
                } else if self.consume_kw("TERMINATED")? {
                    self.expect_kw("BY")?;
                    let tok = self.expect_kind("LINES TERMINATED BY string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    lines_terminated_by = s.into_owned();
                    matched_any = true;
                } else {
                    break;
                }
            }
            if !matched_any {
                return Err(self.unexpected_token("STARTING BY or TERMINATED BY"));
            }
        }
        Ok(IntoFile {
            dump: false,
            path: Cow::Borrowed(""),
            fields_terminated_by,
            fields_enclosed_by,
            fields_optionally_enclosed,
            fields_escaped_by,
            lines_starting_by,
            lines_terminated_by,
        })
    }

    /// Whether `INTO` continues with `OUTFILE` or `DUMPFILE`.
    fn at_into_file(&mut self) -> Result<bool, SqlError> {
        Ok(self.is_kw("INTO")
            && matches!(self.peek()?.kind, TokenKind::Word(w)
                if w.eq_ignore_ascii_case("OUTFILE") || w.eq_ignore_ascii_case("DUMPFILE")))
    }

    fn parse_into_file(&mut self) -> Result<IntoFile<'a>, SqlError> {
        self.expect_kw("INTO")?;
        let dump = self.is_kw("DUMPFILE");
        self.advance()?;
        let tok = self.expect_kind("file name string", |k| matches!(k, TokenKind::StrLit(_)))?;
        let TokenKind::StrLit(path) = tok.kind else {
            unreachable!();
        };
        let mut layout = if dump {
            self.parse_file_layout_none()
        } else {
            if self.consume_kw("CHARACTER")? {
                self.expect_kw("SET")?;
                self.parse_word_or_str("character set name")?;
            }
            self.parse_file_layout()?
        };
        layout.dump = dump;
        layout.path = path;
        Ok(layout)
    }

    fn parse_file_layout_none(&self) -> IntoFile<'a> {
        IntoFile {
            dump: false,
            path: Cow::Borrowed(""),
            fields_terminated_by: String::new(),
            fields_enclosed_by: String::new(),
            fields_optionally_enclosed: false,
            fields_escaped_by: String::new(),
            lines_starting_by: String::new(),
            lines_terminated_by: String::new(),
        }
    }

    fn parse_analyze_table(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("ANALYZE")?;
        let local = if self.is_kw("LOCAL") || self.is_kw("NO_WRITE_TO_BINLOG") {
            self.advance()?;
            true
        } else {
            false
        };
        self.expect_kw("TABLE")?;
        let mut tables = vec![self.parse_qualified_table()?];
        while matches!(self.current.kind, TokenKind::Comma) {
            self.advance()?;
            tables.push(self.parse_qualified_table()?);
        }
        Ok(Statement::AnalyzeTable { tables, local })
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

    fn parse_lock_tables(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("LOCK")?;
        if !(self.consume_kw("TABLES")? || self.consume_kw("TABLE")?) {
            return Err(self.unexpected_token("TABLES"));
        }
        let mut items = Vec::with_capacity(2);
        loop {
            let table = self.parse_qualified_table()?;
            let alias = if self.consume_kw("AS")? {
                Some(self.parse_ident()?)
            } else if !self.is_kw("READ") && !self.is_kw("WRITE") && !self.is_kw("LOW_PRIORITY") {
                match &self.current.kind {
                    TokenKind::Word(w) if !is_reserved_keyword(w) => Some(self.parse_ident()?),
                    TokenKind::QuotedIdent(_) => Some(self.parse_ident()?),
                    _ => None,
                }
            } else {
                None
            };
            let write = if self.consume_kw("READ")? {
                let _ = self.consume_kw("LOCAL")?;
                false
            } else if self.consume_kw("LOW_PRIORITY")? {
                self.expect_kw("WRITE")?;
                true
            } else if self.consume_kw("WRITE")? {
                true
            } else {
                return Err(self.unexpected_token("READ or WRITE"));
            };
            items.push(TableLockItem {
                table,
                alias,
                write,
            });
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        Ok(Statement::LockTables(items))
    }

    fn parse_unlock_tables(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("UNLOCK")?;
        if !(self.consume_kw("TABLES")? || self.consume_kw("TABLE")?) {
            return Err(self.unexpected_token("TABLES"));
        }
        Ok(Statement::UnlockTables)
    }

    fn parse_start_transaction(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("START")?;
        if self.consume_kw("REPLICA")? {
            return Ok(Statement::StartReplica);
        }
        self.expect_kw("TRANSACTION")?;
        let (mut snapshot, mut read_only) = (false, None);
        loop {
            if self.consume_kw("WITH")? {
                self.expect_kw("CONSISTENT")?;
                self.expect_kw("SNAPSHOT")?;
                snapshot = true;
            } else if self.consume_kw("READ")? {
                let only = if self.consume_kw("ONLY")? {
                    true
                } else {
                    self.expect_kw("WRITE")?;
                    false
                };
                if read_only.is_some_and(|before| before != only) {
                    return Err(SqlError::syntax(
                        "READ ONLY and READ WRITE cannot be combined",
                        Some(self.current.span),
                    ));
                }
                read_only = Some(only);
            } else {
                break;
            }
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        Ok(match read_only {
            Some(read_only) => Statement::StartTransaction {
                read_only,
                snapshot,
            },
            None if snapshot => Statement::BeginConsistentSnapshot,
            None => Statement::Begin,
        })
    }

    /// `[AND [NO] CHAIN] [[NO] RELEASE]` after `COMMIT` or `ROLLBACK`.
    fn parse_end_transaction(&mut self, commit: bool) -> Result<Option<Statement<'a>>, SqlError> {
        let mut chain = None;
        if self.consume_kw("AND")? {
            let no = self.consume_kw("NO")?;
            self.expect_kw("CHAIN")?;
            chain = Some(!no);
        }
        let release = if self.consume_kw("NO")? {
            self.expect_kw("RELEASE")?;
            Some(false)
        } else if self.consume_kw("RELEASE")? {
            Some(true)
        } else {
            None
        };
        if chain == Some(true) && release == Some(true) {
            return Err(SqlError::syntax(
                "AND CHAIN and RELEASE cannot be combined",
                Some(self.current.span),
            ));
        }
        Ok(
            (chain.is_some() || release.is_some()).then_some(Statement::EndTransaction {
                commit,
                chain,
                release,
            }),
        )
    }

    fn parse_commit(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("COMMIT")?;
        let _ = self.consume_kw("WORK")?;
        Ok(self
            .parse_end_transaction(true)?
            .unwrap_or(Statement::Commit))
    }

    fn parse_rollback(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("ROLLBACK")?;
        let _ = self.consume_kw("WORK")?;
        if self.consume_kw("TO")? {
            let _ = self.consume_kw("SAVEPOINT")?;
            let name = self.parse_ident()?;
            return Ok(Statement::RollbackToSavepoint(name));
        }
        Ok(self
            .parse_end_transaction(false)?
            .unwrap_or(Statement::Rollback))
    }

    fn parse_savepoint(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("SAVEPOINT")?;
        let name = self.parse_ident()?;
        Ok(Statement::Savepoint(name))
    }

    fn parse_release_savepoint(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("RELEASE")?;
        self.expect_kw("SAVEPOINT")?;
        let name = self.parse_ident()?;
        Ok(Statement::ReleaseSavepoint(name))
    }

    fn enter_nesting(&mut self, span: Span) -> Result<(), SqlError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(SqlError::stack_overrun(MAX_EXPR_DEPTH, Some(span)));
        }
        Ok(())
    }

    fn leave_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Records a node whose tallest child is `child_height` high. Every node built from parsed
    /// children comes through here, so no tree taller than the limit is ever built.
    fn grow(&mut self, child_height: usize) -> Result<(), SqlError> {
        self.height = child_height + 1;
        if self.height > MAX_EXPR_DEPTH {
            return Err(SqlError::stack_overrun(
                MAX_EXPR_DEPTH,
                Some(self.current.span),
            ));
        }
        self.peak = self.peak.max(self.height);
        Ok(())
    }

    /// Builds one node over everything `parse` parses (and a child `tallest` high, if any).
    fn framed<T>(
        &mut self,
        tallest: usize,
        parse: impl FnOnce(&mut Self) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        let outer = std::mem::replace(&mut self.peak, tallest);
        let node = parse(self)?;
        let tallest = std::mem::replace(&mut self.peak, outer);
        self.grow(tallest)?;
        Ok(node)
    }

    /// Parses the query of a subquery, derived table or CTE.
    fn parse_subquery_body(&mut self, open: Span) -> Result<QueryBody<'a>, SqlError> {
        if self.query_depth >= self.max_nesting {
            return Err(SqlError::select_nesting(Some(open)));
        }
        self.query_depth += 1;
        self.enter_nesting(open)?;
        let body = self.parse_query_body();
        self.leave_nesting();
        self.query_depth -= 1;
        body
    }

    /// Joins an `OR` or `AND` chain into a balanced tree. Both operators are associative, the
    /// operands keep their order, and `a OR b OR ...` stays only logarithmically tall.
    fn balance(
        &mut self,
        op: BinaryOp,
        mut operands: Vec<(Expr<'a>, usize)>,
    ) -> Result<Expr<'a>, SqlError> {
        while operands.len() > 1 {
            let mut rest = std::mem::take(&mut operands).into_iter();
            while let Some((lhs, left_height)) = rest.next() {
                let Some((rhs, right_height)) = rest.next() else {
                    operands.push((lhs, left_height));
                    break;
                };
                self.grow(left_height.max(right_height))?;
                let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
                let kind = ExprKind::Binary {
                    op,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                };
                operands.push((Expr { kind, span }, self.height));
            }
        }
        let (expr, height) = operands.pop().expect("an operator chain has operands");
        self.height = height;
        Ok(expr)
    }

    fn parse_expr(&mut self) -> Result<Expr<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::LParen) {
            let lhs = self.parse_paren_primary()?;
            return self.parse_expr_with_lhs(lhs);
        }
        self.parse_expr_non_lparen()
    }

    #[inline(never)]
    fn parse_expr_non_lparen(&mut self) -> Result<Expr<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::At) {
            return self.parse_expr_at();
        }
        if self.is_kw("NOT") {
            let lhs = self.parse_not_prefix()?;
            let and = self.parse_and_tail(lhs)?;
            let xor = self.parse_xor_tail(and)?;
            return self.parse_or_tail(xor);
        }
        let lhs = if matches!(self.current.kind, TokenKind::Minus | TokenKind::Plus) {
            self.parse_unary_sign()?
        } else if matches!(self.current.kind, TokenKind::Bang | TokenKind::Tilde) {
            self.parse_unary_not_or_invert()?
        } else if self.is_kw("BINARY") {
            self.parse_unary_binary()?
        } else {
            self.parse_primary_non_paren()?
        };
        self.parse_expr_with_lhs(lhs)
    }

    /// Parses one or more nested parenthesized expressions (or a scalar subquery) iteratively so
    /// deeply nested `(((...)))` chains execute in O(1) stack space and never overflow small
    /// thread stacks (e.g. macOS debug test threads).
    #[inline(never)]
    fn parse_paren_primary(&mut self) -> Result<Expr<'a>, SqlError> {
        let mut opens: Vec<Span> = Vec::new();
        let mut inner_opt: Option<Expr<'a>> = None;

        while matches!(self.current.kind, TokenKind::LParen) {
            let open = match self.advance() {
                Ok(tok) => tok,
                Err(err) => {
                    for _ in 0..opens.len() {
                        self.leave_nesting();
                    }
                    return Err(err);
                }
            };
            if self.at_query_start() {
                match self.parse_primary_scalar_subquery(open.span) {
                    Ok(subq) => {
                        inner_opt = Some(subq);
                        break;
                    }
                    Err(err) => {
                        for _ in 0..opens.len() {
                            self.leave_nesting();
                        }
                        return Err(err);
                    }
                }
            }
            if let Err(err) = self.enter_nesting(open.span) {
                for _ in 0..opens.len() {
                    self.leave_nesting();
                }
                return Err(err);
            }
            opens.push(open.span);
        }

        let mut expr = match inner_opt {
            Some(subq) => {
                if !opens.is_empty() {
                    let cont = (|| -> Result<Expr<'a>, SqlError> {
                        if self.is_set_op_kw() {
                            let Expr {
                                kind: ExprKind::ScalarSubquery(body),
                                span: subq_span,
                            } = subq
                            else {
                                unreachable!(
                                    "parse_primary_scalar_subquery returns ScalarSubquery"
                                );
                            };
                            let set_body = self.framed(self.height, |p| {
                                p.parse_set_op_continuation(Vec::new(), *body)
                            })?;
                            return Ok(Expr {
                                kind: ExprKind::ScalarSubquery(Box::new(set_body)),
                                span: subq_span,
                            });
                        }
                        if self.is_kw("ORDER") || self.is_kw("LIMIT") {
                            return self.attach_subquery_order_limit(subq);
                        }
                        self.parse_expr_with_lhs(subq)
                    })();
                    match cont {
                        Ok(e) => e,
                        Err(err) => {
                            for _ in 0..opens.len() {
                                self.leave_nesting();
                            }
                            return Err(err);
                        }
                    }
                } else {
                    subq
                }
            }
            None => match self.parse_expr_non_lparen() {
                Ok(e) => e,
                Err(err) => {
                    for _ in 0..opens.len() {
                        self.leave_nesting();
                    }
                    return Err(err);
                }
            },
        };

        // Unwind inner parentheses (all except the outermost `opens[0]`): each closing `)` may be
        // followed by operators inside the enclosing paren (e.g. `((1 + 2) * 3)`).
        while opens.len() > 1 {
            let open_span = opens.pop().expect("len > 1");
            self.leave_nesting();
            expr = match self.parse_row_tail(expr, open_span) {
                Ok(row) => row,
                Err(err) => {
                    for _ in 0..=opens.len() {
                        self.leave_nesting();
                    }
                    return Err(err);
                }
            };
            let close = match self.expect_kind("')'", |k| matches!(k, TokenKind::RParen)) {
                Ok(c) => c,
                Err(err) => {
                    for _ in 0..opens.len() {
                        self.leave_nesting();
                    }
                    return Err(err);
                }
            };
            expr.span = Span::new(
                open_span.start,
                close.span.end,
                open_span.line,
                open_span.column,
            );
            expr = if matches!(expr.kind, ExprKind::ScalarSubquery(_)) && self.is_set_op_kw() {
                let Expr {
                    kind: ExprKind::ScalarSubquery(body),
                    span: subq_span,
                } = expr
                else {
                    unreachable!();
                };
                match self.framed(self.height, |p| {
                    p.parse_set_op_continuation(Vec::new(), *body)
                }) {
                    Ok(set_body) => Expr {
                        kind: ExprKind::ScalarSubquery(Box::new(set_body)),
                        span: subq_span,
                    },
                    Err(err) => {
                        for _ in 0..opens.len() {
                            self.leave_nesting();
                        }
                        return Err(err);
                    }
                }
            } else if matches!(expr.kind, ExprKind::ScalarSubquery(_))
                && (self.is_kw("ORDER") || self.is_kw("LIMIT"))
            {
                match self.attach_subquery_order_limit(expr) {
                    Ok(e) => e,
                    Err(err) => {
                        for _ in 0..opens.len() {
                            self.leave_nesting();
                        }
                        return Err(err);
                    }
                }
            } else {
                match self.parse_expr_with_lhs(expr) {
                    Ok(e) => e,
                    Err(err) => {
                        for _ in 0..opens.len() {
                            self.leave_nesting();
                        }
                        return Err(err);
                    }
                }
            };
        }

        if let Some(open_span) = opens.pop() {
            self.leave_nesting();
            expr = self.parse_row_tail(expr, open_span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            expr.span = Span::new(
                open_span.start,
                close.span.end,
                open_span.line,
                open_span.column,
            );
        }
        Ok(expr)
    }

    #[inline(never)]
    fn parse_expr_at(&mut self) -> Result<Expr<'a>, SqlError> {
        let (name, var_span) = self.parse_user_var_name()?;
        if matches!(self.current.kind, TokenKind::ColonEq) {
            let op_tok = self.advance()?;
            self.enter_nesting(op_tok.span)?;
            let rhs_res = self.parse_expr();
            self.leave_nesting();
            let rhs = rhs_res?;
            self.grow(self.height)?;
            let span = Span::new(var_span.start, rhs.span.end, var_span.line, var_span.column);
            return Ok(Expr {
                kind: ExprKind::AssignUserVar {
                    name,
                    value: Box::new(rhs),
                },
                span,
            });
        }
        let lhs = Expr {
            kind: ExprKind::UserVar(name),
            span: var_span,
        };
        self.grow(0)?;
        self.parse_expr_with_lhs(lhs)
    }

    /// Continues parsing a full expression when the initial primary `lhs` (e.g. `t.col`) was
    /// already consumed during `SELECT` wildcard disambiguation.
    fn parse_expr_with_lhs(&mut self, primary: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        let post = self.parse_postfix_tail(primary)?;
        let concat = self.parse_concat_tail(post)?;
        let power = self.parse_bit_xor_tail(concat)?;
        let mul = self.parse_multiplicative_tail(power)?;
        let add = self.parse_additive_tail(mul)?;
        let shift = self.parse_shift_tail(add)?;
        let bit_and = self.parse_bit_and_tail(shift)?;
        let bit_or = self.parse_bit_or_tail(bit_and)?;
        let cmp = self.parse_comparison_tail(bit_or)?;
        let and = self.parse_and_tail(cmp)?;
        let xor = self.parse_xor_tail(and)?;
        self.parse_or_tail(xor)
    }

    fn parse_or_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        if !self.is_or() {
            return Ok(lhs);
        }
        let mut operands = vec![(lhs, self.height)];
        while self.is_or() {
            self.advance()?;
            let rhs = self.parse_xor()?;
            operands.push((rhs, self.height));
        }
        self.balance(BinaryOp::Or, operands)
    }

    fn parse_and(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_not()?;
        self.parse_and_tail(lhs)
    }

    fn parse_and_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        if !self.is_kw("AND") && !matches!(self.current.kind, TokenKind::AndAnd) {
            return Ok(lhs);
        }
        let mut operands = vec![(lhs, self.height)];
        while self.consume_and()? {
            let rhs = self.parse_not()?;
            operands.push((rhs, self.height));
        }
        self.balance(BinaryOp::And, operands)
    }

    fn parse_not(&mut self) -> Result<Expr<'a>, SqlError> {
        if self.is_kw("NOT") {
            return self.parse_not_prefix();
        }
        self.parse_comparison()
    }

    #[inline(never)]
    fn parse_not_prefix(&mut self) -> Result<Expr<'a>, SqlError> {
        let not_tok = self.advance()?;
        if self.is_kw("EXISTS") {
            self.advance()?;
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let query = self.parse_subquery_body(open.span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            self.grow(self.height)?;
            return Ok(Expr {
                kind: ExprKind::Exists {
                    query: Box::new(query),
                    negated: true,
                },
                span: Span::new(
                    not_tok.span.start,
                    close.span.end,
                    not_tok.span.line,
                    not_tok.span.column,
                ),
            });
        }
        self.enter_nesting(not_tok.span)?;
        let res = self.parse_not();
        self.leave_nesting();
        let inner = res?;
        self.grow(self.height)?;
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
    }

    fn parse_comparison(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_bit_or()?;
        self.parse_comparison_tail(lhs)
    }

    /// `bool_pri` of MySQL's grammar: predicates joined by comparisons and `IS`.
    fn parse_comparison_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        let mut lhs = self.parse_predicate_tail(lhs)?;
        loop {
            if self.consume_kw("IS")? {
                lhs = self.parse_is(lhs)?;
                continue;
            }
            let lhs_height = self.height;
            let op = match self.current.kind {
                TokenKind::Eq => BinaryOp::Eq,
                TokenKind::NullSafeEq => BinaryOp::NullSafeEq,
                TokenKind::Neq => BinaryOp::Neq,
                TokenKind::Lt => BinaryOp::Lt,
                TokenKind::LtEq => BinaryOp::LtEq,
                TokenKind::Gt => BinaryOp::Gt,
                TokenKind::GtEq => BinaryOp::GtEq,
                _ => return Ok(lhs),
            };
            self.advance()?;
            lhs = self.parse_comparison_rhs(op, lhs, lhs_height)?;
        }
    }

    /// At most one `[NOT] BETWEEN`, `IN`, `LIKE` or `REGEXP` after an operand.
    fn parse_predicate_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        if self.is_kw("NOT") {
            let next_kind = match self.peek()?.kind {
                TokenKind::Word(w) if w.eq_ignore_ascii_case("BETWEEN") => Some(1u8),
                TokenKind::Word(w) if w.eq_ignore_ascii_case("IN") => Some(1u8),
                TokenKind::Word(w) if w.eq_ignore_ascii_case("LIKE") => Some(2u8),
                TokenKind::Word(w)
                    if w.eq_ignore_ascii_case("REGEXP") || w.eq_ignore_ascii_case("RLIKE") =>
                {
                    Some(3u8)
                }
                _ => None,
            };
            match next_kind {
                Some(1) => {
                    self.advance()?; // NOT
                    return self.parse_between_or_in(lhs, true);
                }
                Some(2) => {
                    self.advance()?; // NOT
                    return self.parse_like(lhs, true);
                }
                Some(3) => {
                    self.advance()?; // NOT
                    return self.parse_regexp(lhs, true);
                }
                _ => {}
            }
        }

        if self.is_kw("BETWEEN") || self.is_kw("IN") {
            return self.parse_between_or_in(lhs, false);
        }
        if self.is_kw("LIKE") {
            return self.parse_like(lhs, false);
        }
        if self.is_kw("REGEXP") || self.is_kw("RLIKE") {
            return self.parse_regexp(lhs, false);
        }
        for (first, second) in [("SOUNDS", "LIKE"), ("MEMBER", "OF")] {
            if self.is_kw(first)
                && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case(second))
            {
                return self.parse_word_operator(lhs, first == "SOUNDS");
            }
        }

        Ok(lhs)
    }

    /// `a SOUNDS LIKE b` or `a MEMBER OF (b)`, from the first word.
    fn parse_word_operator(&mut self, lhs: Expr<'a>, sounds: bool) -> Result<Expr<'a>, SqlError> {
        self.advance()?;
        self.advance()?;
        let lhs_height = self.height;
        let rhs = if sounds {
            self.parse_bit_or()?
        } else {
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            self.enter_nesting(open.span)?;
            let array = self.parse_expr()?;
            self.leave_nesting();
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            array
        };
        self.grow(lhs_height.max(self.height))?;
        let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
        let call = |name: &'static str, args, span| Expr {
            kind: ExprKind::FuncCall {
                name: Cow::Borrowed(name),
                args,
            },
            span,
        };
        if !sounds {
            return Ok(call("MEMBER OF", vec![lhs, rhs], span));
        }
        self.grow(self.height)?;
        let (left_span, right_span) = (lhs.span, rhs.span);
        Ok(Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::Eq,
                left: Box::new(call("SOUNDEX", vec![lhs], left_span)),
                right: Box::new(call("SOUNDEX", vec![rhs], right_span)),
            },
            span,
        })
    }

    /// What follows a comparison operator.
    fn parse_comparison_rhs(
        &mut self,
        op: BinaryOp,
        lhs: Expr<'a>,
        lhs_height: usize,
    ) -> Result<Expr<'a>, SqlError> {
        if (self.is_kw("ANY") || self.is_kw("SOME"))
            && matches!(self.peek()?.kind, TokenKind::LParen)
            || self.is_kw("ALL")
        {
            let kw_span = self.current.span;
            let quantifier = if self.consume_kw("ALL")? {
                SubqueryQuantifier::All
            } else {
                let _ = self.advance()?; // ANY or SOME
                SubqueryQuantifier::Any
            };
            if !matches!(
                op,
                BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq
            ) {
                return Err(SqlError::syntax(
                    "Quantified subquery comparison does not support <=>",
                    Some(kw_span),
                ));
            }
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let query = self.parse_subquery_body(open.span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            self.grow(lhs_height.max(self.height))?;
            let span = Span::new(
                lhs.span.start,
                close.span.end,
                lhs.span.line,
                lhs.span.column,
            );
            // A row can only be compared as `IN` and `NOT IN` are.
            if matches!(&lhs.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("ROW"))
                && let negated = op == BinaryOp::Neq
                && (op, quantifier)
                    == (
                        if negated { BinaryOp::Neq } else { BinaryOp::Eq },
                        if negated {
                            SubqueryQuantifier::All
                        } else {
                            SubqueryQuantifier::Any
                        },
                    )
            {
                return Ok(Expr {
                    kind: ExprKind::InSubquery {
                        expr: Box::new(lhs),
                        query: Box::new(query),
                        negated,
                    },
                    span,
                });
            }
            return Ok(Expr {
                kind: ExprKind::QuantifiedSubquery {
                    op,
                    quantifier,
                    expr: Box::new(lhs),
                    query: Box::new(query),
                },
                span,
            });
        }
        let rhs = self.parse_bit_or()?;
        let rhs = self.parse_predicate_tail(rhs)?;
        let height = lhs_height.max(self.height);
        self.comparison(op, lhs, rhs, height)
    }

    fn parse_like(&mut self, lhs: Expr<'a>, negated: bool) -> Result<Expr<'a>, SqlError> {
        self.expect_kw("LIKE")?;
        let mut tallest = self.height;
        let pattern = self.parse_bit_or()?;
        tallest = tallest.max(self.height);
        let mut end = pattern.span.end;
        let escape = if self.consume_kw("ESCAPE")? {
            let esc = self.parse_bit_or()?;
            tallest = tallest.max(self.height);
            end = esc.span.end;
            Some(Box::new(esc))
        } else {
            None
        };
        self.grow(tallest)?;
        let span = Span::new(lhs.span.start, end, lhs.span.line, lhs.span.column);
        Ok(Expr {
            kind: ExprKind::Like {
                expr: Box::new(lhs),
                pattern: Box::new(pattern),
                escape,
                negated,
            },
            span,
        })
    }

    fn parse_regexp(&mut self, lhs: Expr<'a>, negated: bool) -> Result<Expr<'a>, SqlError> {
        self.advance()?; // REGEXP or RLIKE
        let lhs_height = self.height;
        let pattern = self.parse_bit_or()?;
        self.grow(lhs_height.max(self.height))?;
        let span = Span::new(
            lhs.span.start,
            pattern.span.end,
            lhs.span.line,
            lhs.span.column,
        );
        Ok(Expr {
            kind: ExprKind::Regexp {
                expr: Box::new(lhs),
                pattern: Box::new(pattern),
                negated,
            },
            span,
        })
    }

    fn parse_between_or_in(&mut self, lhs: Expr<'a>, negated: bool) -> Result<Expr<'a>, SqlError> {
        let mut tallest = self.height;
        if self.consume_kw("BETWEEN")? {
            let low = self.parse_bit_or()?;
            tallest = tallest.max(self.height);
            self.expect_kw("AND")?;
            let high = self.parse_bit_or()?;
            self.grow(tallest.max(self.height))?;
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
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            if self.at_query_start()
                || (matches!(self.current.kind, TokenKind::LParen)
                    && self.lparen_starts_in_subquery())
            {
                let query = self.parse_subquery_body(open.span)?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                self.grow(tallest.max(self.height))?;
                let span = Span::new(
                    lhs.span.start,
                    close.span.end,
                    lhs.span.line,
                    lhs.span.column,
                );
                return Ok(Expr {
                    kind: ExprKind::InSubquery {
                        expr: Box::new(lhs),
                        query: Box::new(query),
                        negated,
                    },
                    span,
                });
            }
            // Items parse as full expressions, which may hold another `IN` list.
            self.enter_nesting(open.span)?;
            let mut list = Vec::with_capacity(4);
            loop {
                list.push(self.parse_expr()?);
                tallest = tallest.max(self.height);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            self.leave_nesting();
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            self.grow(tallest)?;
            let span = Span::new(
                lhs.span.start,
                close.span.end,
                lhs.span.line,
                lhs.span.column,
            );
            if matches!(&lhs.kind, ExprKind::FuncCall { name, args }
                if name.eq_ignore_ascii_case("ROW") && args.len() > 1)
            {
                return self.row_in_list(lhs, list, negated, span, tallest);
            }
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

    fn parse_interval_clause(&mut self) -> Result<(Expr<'a>, IntervalUnit, Span), SqlError> {
        let keyword = self.expect_kw("INTERVAL")?;
        // The amount may itself add another `INTERVAL`.
        self.enter_nesting(keyword)?;
        let amount = self.parse_additive()?;
        self.leave_nesting();
        let unit_tok = self.expect_kind("interval unit", |k| matches!(k, TokenKind::Word(_)))?;
        let TokenKind::Word(u) = unit_tok.kind else {
            unreachable!();
        };
        let Some(unit) = IntervalUnit::from_name(u) else {
            return Err(SqlError::syntax(
                format!("Unknown INTERVAL unit '{u}'"),
                Some(unit_tok.span),
            ));
        };
        Ok((amount, unit, unit_tok.span))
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
            let lhs_height = self.height;
            if self.is_kw("INTERVAL") {
                let (amount, unit, end_span) = self.parse_interval_clause()?;
                self.grow(lhs_height.max(self.height))?;
                let span = Span::new(lhs.span.start, end_span.end, lhs.span.line, lhs.span.column);
                lhs = Expr {
                    kind: ExprKind::DateAddSub {
                        base: Box::new(lhs),
                        amount: Box::new(amount),
                        unit,
                        add: matches!(op, BinaryOp::Add),
                    },
                    span,
                };
                continue;
            }
            let rhs = self.parse_multiplicative()?;
            self.grow(lhs_height.max(self.height))?;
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
        let lhs = self.parse_factor()?;
        self.parse_multiplicative_tail(lhs)
    }

    fn parse_multiplicative_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        loop {
            if self.is_kw("DIV") {
                self.advance()?;
                let lhs_height = self.height;
                let rhs = self.parse_factor()?;
                self.grow(lhs_height.max(self.height))?;
                let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
                lhs = Expr {
                    kind: ExprKind::FuncCall {
                        name: Cow::Borrowed("DIV"),
                        args: vec![lhs, rhs],
                    },
                    span,
                };
                continue;
            }
            let op = match self.current.kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                TokenKind::Word(w) if w.eq_ignore_ascii_case("MOD") => BinaryOp::Mod,
                _ => break,
            };
            self.advance()?;
            let lhs_height = self.height;
            let rhs = self.parse_factor()?;
            self.grow(lhs_height.max(self.height))?;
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
        if matches!(self.current.kind, TokenKind::Minus | TokenKind::Plus) {
            return self.parse_unary_sign();
        }
        if matches!(self.current.kind, TokenKind::Bang | TokenKind::Tilde) {
            return self.parse_unary_not_or_invert();
        }
        if self.is_kw("BINARY") {
            return self.parse_unary_binary();
        }
        let primary = self.parse_primary()?;
        self.parse_postfix_tail(primary)
    }

    #[inline(never)]
    fn parse_unary_binary(&mut self) -> Result<Expr<'a>, SqlError> {
        let op_tok = self.advance()?;
        self.enter_nesting(op_tok.span)?;
        let res = self.parse_unary();
        self.leave_nesting();
        let operand = res?;
        self.grow(self.height)?;
        let span = Span::new(
            op_tok.span.start,
            operand.span.end,
            op_tok.span.line,
            op_tok.span.column,
        );
        Ok(Expr {
            kind: ExprKind::UnaryBinary(Box::new(operand)),
            span,
        })
    }

    #[inline(never)]
    fn parse_unary_sign(&mut self) -> Result<Expr<'a>, SqlError> {
        let is_neg = matches!(self.current.kind, TokenKind::Minus);
        let op_tok = self.advance()?;
        self.enter_nesting(op_tok.span)?;
        let res = self.parse_unary();
        self.leave_nesting();
        let operand = res?;
        self.grow(self.height)?;
        let span = Span::new(
            op_tok.span.start,
            operand.span.end,
            op_tok.span.line,
            op_tok.span.column,
        );
        Ok(Expr {
            kind: if is_neg {
                ExprKind::UnaryNeg(Box::new(operand))
            } else {
                ExprKind::UnaryPos(Box::new(operand))
            },
            span,
        })
    }

    fn parse_postfix_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        while matches!(self.current.kind, TokenKind::Arrow | TokenKind::ArrowGt) {
            let unquote = matches!(self.current.kind, TokenKind::ArrowGt);
            let op_tok = self.advance()?;
            let lhs_height = self.height;
            let rhs = self.parse_primary()?;
            self.grow(lhs_height.max(self.height))?;
            if unquote {
                self.grow(self.height)?;
            }
            let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
            let extracted = Expr {
                kind: ExprKind::FuncCall {
                    name: Cow::Borrowed("JSON_EXTRACT"),
                    args: vec![lhs, rhs],
                },
                span,
            };
            lhs = if unquote {
                Expr {
                    kind: ExprKind::FuncCall {
                        name: Cow::Borrowed("JSON_UNQUOTE"),
                        args: vec![extracted],
                    },
                    span: Span::new(span.start, span.end, op_tok.span.line, op_tok.span.column),
                }
            } else {
                extracted
            };
        }
        while self.consume_kw("COLLATE")? {
            let (coll_name, coll_span) = self.parse_word_or_str("collation name")?;
            let Some(collation) = Collation::from_name(&coll_name) else {
                return Err(SqlError::unknown_collation(&coll_name, Some(coll_span)));
            };
            self.grow(self.height)?;
            let span = Span::new(
                lhs.span.start,
                coll_span.end,
                lhs.span.line,
                lhs.span.column,
            );
            lhs = Expr {
                kind: ExprKind::Collate {
                    expr: Box::new(lhs),
                    collation,
                },
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self) -> Result<Expr<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::LParen) {
            return self.parse_paren_primary();
        }
        self.parse_primary_non_paren()
    }

    #[inline(never)]
    fn parse_primary_scalar_subquery(&mut self, open_span: Span) -> Result<Expr<'a>, SqlError> {
        let query = self.parse_subquery_body(open_span)?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        self.grow(self.height)?;
        Ok(Expr {
            kind: ExprKind::ScalarSubquery(Box::new(query)),
            span: Span::new(
                open_span.start,
                close.span.end,
                open_span.line,
                open_span.column,
            ),
        })
    }

    fn parse_primary_non_paren(&mut self) -> Result<Expr<'a>, SqlError> {
        self.framed(0, Self::parse_primary_parts)
    }

    /// The arguments of the function `fname`, after its `(`. Returns the name the call is
    /// evaluated under: syntax of its own, such as `TRIM(LEADING .. FROM ..)`, gets a name with a
    /// space, which no SQL can spell as a function name.
    #[inline(never)]
    fn parse_call_args(&mut self, fname: &'a str) -> Result<(&'a str, Vec<Expr<'a>>), SqlError> {
        let is = |name: &str| fname.eq_ignore_ascii_case(name);
        let mut args = Vec::new();
        if matches!(self.current.kind, TokenKind::RParen) {
            return Ok((fname, args));
        }
        if is("POSITION") {
            args.push(self.parse_additive()?);
            self.expect_kw("IN")?;
            args.push(self.parse_expr()?);
            return Ok(("LOCATE", args));
        }
        if is("TRIM") {
            let side = if self.consume_kw("LEADING")? {
                Some("TRIM LEADING")
            } else if self.consume_kw("TRAILING")? {
                Some("TRIM TRAILING")
            } else if self.consume_kw("BOTH")? {
                Some("TRIM BOTH")
            } else {
                None
            };
            // `[remstr] FROM str`, evaluated as `(str [, remstr])`.
            let first = match side {
                Some(_) if self.is_kw("FROM") => None,
                _ => Some(self.parse_expr()?),
            };
            if side.is_some() {
                self.expect_kw("FROM")?;
            } else if !self.consume_kw("FROM")? {
                args.extend(first);
                return self.parse_more_args(fname, args);
            }
            args.push(self.parse_expr()?);
            args.extend(first);
            return Ok((side.unwrap_or("TRIM BOTH"), args));
        }
        if is("EXTRACT") {
            args.push(self.parse_unit_name()?);
            self.expect_kw("FROM")?;
            args.push(self.parse_expr()?);
            return Ok((fname, args));
        }
        if is("TIMESTAMPADD") || is("TIMESTAMPDIFF") {
            args.push(self.parse_unit_name()?);
            self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
            args.push(self.parse_expr()?);
            return self.parse_more_args(fname, args);
        }
        if is("GET_FORMAT") {
            let (kind, span) = self.parse_word_or_str("DATE, TIME or DATETIME")?;
            let kind = ["DATE", "TIME", "DATETIME", "TIMESTAMP"]
                .into_iter()
                .find(|k| kind.eq_ignore_ascii_case(k))
                .ok_or_else(|| SqlError::syntax("Unknown GET_FORMAT type", Some(span)))?;
            args.push(Expr {
                kind: ExprKind::StrLit(Cow::Borrowed(kind)),
                span,
            });
            return self.parse_more_args(fname, args);
        }
        if is("JSON_VALUE") {
            return self.parse_json_value(fname);
        }
        args.push(self.parse_expr()?);
        if is("WEIGHT_STRING") && self.consume_kw("AS")? {
            return self.parse_weight_length(args);
        }
        if (is("SUBSTR") || is("SUBSTRING") || is("MID")) && self.consume_kw("FROM")? {
            args.push(self.parse_expr()?);
            if self.consume_kw("FOR")? {
                args.push(self.parse_expr()?);
            }
            return Ok((fname, args));
        }
        let (name, args) = self.parse_more_args(fname, args)?;
        if is("CHAR") && self.consume_kw("USING")? {
            let (cs, cs_span) = self.parse_word_or_str("character set name")?;
            let binary = cs.eq_ignore_ascii_case("binary");
            let utf8 = ["utf8mb4", "utf8mb3", "utf8"]
                .iter()
                .any(|n| cs.eq_ignore_ascii_case(n));
            if is_single_byte_charset(&cs) {
                let bytes = Expr {
                    kind: ExprKind::FuncCall {
                        name: Cow::Borrowed("CHAR BINARY"),
                        args,
                    },
                    span: cs_span,
                };
                let cs = Expr {
                    kind: ExprKind::StrLit(cs),
                    span: cs_span,
                };
                return Ok(("CHARSET LOSSY", vec![bytes, cs]));
            }
            if !binary && !utf8 {
                return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
            }
            let name = if binary {
                "CHAR BINARY"
            } else {
                "CHAR UTF8MB4"
            };
            return Ok((name, args));
        }
        Ok((name, args))
    }

    /// The unit of `EXTRACT` or `TIMESTAMPADD`, with or without `SQL_TSI_`, as a literal.
    fn parse_unit_name(&mut self) -> Result<Expr<'a>, SqlError> {
        let (word, span) = self.parse_word_or_str("interval unit")?;
        let bare = word
            .get(8..)
            .filter(|_| word[..8].eq_ignore_ascii_case("SQL_TSI_"))
            .unwrap_or(&word);
        let unit = IntervalUnit::from_name(bare)
            .ok_or_else(|| SqlError::syntax("Unknown INTERVAL unit", Some(span)))?;
        Ok(Expr {
            kind: ExprKind::StrLit(Cow::Borrowed(unit.name())),
            span,
        })
    }

    /// `INTERVAL(n, n1, ...)`, or `INTERVAL amount unit + date` with the interval first.
    #[inline(never)]
    fn parse_interval_first(&mut self) -> Result<Expr<'a>, SqlError> {
        let keyword = self.current.span;
        let parenthesised = matches!(self.peek()?.kind, TokenKind::LParen);
        let (amount, unit) = if parenthesised {
            self.advance()?;
            self.advance()?;
            self.enter_nesting(keyword)?;
            let first = self.parse_expr()?;
            if matches!(self.current.kind, TokenKind::Comma) {
                let (_, args) = self.parse_more_args("INTERVAL", vec![first])?;
                self.leave_nesting();
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                self.grow(self.height)?;
                return Ok(Expr {
                    kind: ExprKind::FuncCall {
                        name: Cow::Borrowed("INTERVAL"),
                        args,
                    },
                    span: Span::new(keyword.start, close.span.end, keyword.line, keyword.column),
                });
            }
            self.leave_nesting();
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let (word, span) = self.parse_word_or_str("interval unit")?;
            let unit = IntervalUnit::from_name(&word)
                .ok_or_else(|| SqlError::syntax("Unknown INTERVAL unit", Some(span)))?;
            (first, unit)
        } else {
            let (amount, unit, _) = self.parse_interval_clause()?;
            (amount, unit)
        };
        let amount_height = self.height;
        self.expect_kind("'+'", |k| matches!(k, TokenKind::Plus))?;
        self.enter_nesting(keyword)?;
        let base = self.parse_multiplicative()?;
        self.leave_nesting();
        self.grow(amount_height.max(self.height))?;
        let span = Span::new(keyword.start, base.span.end, keyword.line, keyword.column);
        Ok(Expr {
            kind: ExprKind::DateAddSub {
                base: Box::new(base),
                amount: Box::new(amount),
                unit,
                add: true,
            },
            span,
        })
    }

    /// `JSON_VALUE(doc, path [RETURNING type] [.. ON EMPTY] [.. ON ERROR])` as the five
    /// arguments the function takes: the type is carried by a cast of `NULL`.
    #[inline(never)]
    fn parse_json_value(&mut self, fname: &'a str) -> Result<(&'a str, Vec<Expr<'a>>), SqlError> {
        let doc = self.parse_expr()?;
        self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
        let path = self.parse_expr()?;
        let span = path.span;
        let literal = |kind| Expr { kind, span };
        let target = if self.consume_kw("RETURNING")? {
            self.parse_cast_type()?
        } else {
            CastType::Char(None)
        };
        let carrier = literal(ExprKind::Cast {
            expr: Box::new(literal(ExprKind::NullLit)),
            target,
        });
        let mut on = [literal(ExprKind::NullLit), literal(ExprKind::NullLit)];
        let mut next = 0;
        while !matches!(self.current.kind, TokenKind::RParen) {
            let value = if self.consume_kw("NULL")? {
                literal(ExprKind::NullLit)
            } else if self.consume_kw("ERROR")? {
                literal(ExprKind::FuncCall {
                    name: Cow::Borrowed(crate::exec::JSON_VALUE_RAISE),
                    args: Vec::new(),
                })
            } else {
                self.expect_kw("DEFAULT")?;
                self.parse_primary()?
            };
            self.expect_kw("ON")?;
            let which = if next == 0 && self.consume_kw("EMPTY")? {
                0
            } else {
                self.expect_kw("ERROR")?;
                1
            };
            if which < next {
                return Err(self.unexpected_token("')'"));
            }
            on[which] = value;
            next = which + 1;
        }
        let [on_empty, on_error] = on;
        Ok((fname, vec![doc, path, carrier, on_empty, on_error]))
    }

    /// `WEIGHT_STRING(e AS CHAR(n))` and `AS BINARY(n)`.
    #[inline(never)]
    fn parse_weight_length(
        &mut self,
        mut args: Vec<Expr<'a>>,
    ) -> Result<(&'a str, Vec<Expr<'a>>), SqlError> {
        let name = if self.consume_kw("BINARY")? {
            "WEIGHT_STRING BINARY"
        } else {
            self.expect_kw("CHAR")?;
            "WEIGHT_STRING CHAR"
        };
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        args.push(self.parse_expr()?);
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok((name, args))
    }

    fn parse_more_args(
        &mut self,
        fname: &'a str,
        mut args: Vec<Expr<'a>>,
    ) -> Result<(&'a str, Vec<Expr<'a>>), SqlError> {
        while matches!(self.current.kind, TokenKind::Comma) {
            self.advance()?;
            args.push(self.parse_expr()?);
        }
        Ok((fname, args))
    }

    #[inline(never)]
    fn parse_primary_parts(&mut self) -> Result<Expr<'a>, SqlError> {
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
        // MATCH (c1, c2, ...) AGAINST (<expr> [IN NATURAL LANGUAGE MODE [WITH QUERY EXPANSION] | IN BOOLEAN MODE | WITH QUERY EXPANSION])
        if self.is_kw("MATCH") {
            let match_tok = self.advance()?;
            self.enter_nesting(match_tok.span)?;
            let parsed: Result<
                (Vec<ColumnRefAst<'a>>, Box<Expr<'a>>, FulltextMode, Span),
                SqlError,
            > = (|| {
                self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
                let mut columns = Vec::with_capacity(2);
                loop {
                    let first = self.parse_ident()?;
                    let col_ref = if matches!(self.current.kind, TokenKind::Dot) {
                        self.advance()?;
                        let second = self.parse_ident()?;
                        if matches!(self.current.kind, TokenKind::Dot) {
                            self.advance()?;
                            let third = self.parse_ident()?;
                            ColumnRefAst {
                                schema: Some(first),
                                table: Some(second),
                                column: third,
                            }
                        } else {
                            ColumnRefAst {
                                schema: None,
                                table: Some(first),
                                column: second,
                            }
                        }
                    } else {
                        ColumnRefAst {
                            schema: None,
                            table: None,
                            column: first,
                        }
                    };
                    columns.push(col_ref);
                    if matches!(self.current.kind, TokenKind::Comma) {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                self.expect_kw("AGAINST")?;
                self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
                let query = Box::new(self.parse_additive()?);
                let mode = if self.consume_kw("IN")? {
                    if self.consume_kw("NATURAL")? {
                        self.expect_kw("LANGUAGE")?;
                        self.expect_kw("MODE")?;
                        if self.consume_kw("WITH")? {
                            self.expect_kw("QUERY")?;
                            self.expect_kw("EXPANSION")?;
                            FulltextMode::NaturalLanguageQueryExpansion
                        } else {
                            FulltextMode::NaturalLanguage
                        }
                    } else if self.consume_kw("BOOLEAN")? {
                        self.expect_kw("MODE")?;
                        FulltextMode::Boolean
                    } else {
                        return Err(self.unexpected_token("NATURAL LANGUAGE MODE or BOOLEAN MODE"));
                    }
                } else if self.consume_kw("WITH")? {
                    self.expect_kw("QUERY")?;
                    self.expect_kw("EXPANSION")?;
                    FulltextMode::QueryExpansion
                } else {
                    FulltextMode::NaturalLanguage
                };
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                Ok((columns, query, mode, close.span))
            })();
            self.leave_nesting();
            let (columns, query, mode, close_span) = parsed?;
            return Ok(Expr {
                kind: ExprKind::MatchAgainst {
                    columns,
                    query,
                    mode,
                },
                span: Span::new(
                    match_tok.span.start,
                    close_span.end,
                    match_tok.span.line,
                    match_tok.span.column,
                ),
            });
        }
        // CASE [operand] WHEN cond THEN res ... [ELSE default] END
        if self.is_kw("CASE") {
            let case_tok = self.advance()?;
            self.enter_nesting(case_tok.span)?;
            type CaseParts<'b> = (
                Option<Box<Expr<'b>>>,
                Vec<(Expr<'b>, Expr<'b>)>,
                Option<Box<Expr<'b>>>,
            );
            let res: Result<CaseParts<'a>, SqlError> = (|| {
                let operand = if !self.is_kw("WHEN") {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                let mut when_clauses = Vec::with_capacity(2);
                while self.consume_kw("WHEN")? {
                    let cond = self.parse_expr()?;
                    self.expect_kw("THEN")?;
                    let result = self.parse_expr()?;
                    when_clauses.push((cond, result));
                }
                if when_clauses.is_empty() {
                    return Err(SqlError::syntax(
                        "CASE expression requires at least one WHEN clause",
                        Some(case_tok.span),
                    ));
                }
                let else_expr = if self.consume_kw("ELSE")? {
                    Some(Box::new(self.parse_expr()?))
                } else {
                    None
                };
                Ok((operand, when_clauses, else_expr))
            })();
            self.leave_nesting();
            let (operand, when_clauses, else_expr) = res?;
            let end_span = self.expect_kw("END")?;
            return Ok(Expr {
                kind: ExprKind::Case {
                    operand,
                    when_clauses,
                    else_expr,
                },
                span: Span::new(
                    case_tok.span.start,
                    end_span.end,
                    case_tok.span.line,
                    case_tok.span.column,
                ),
            });
        }
        if self.is_kw("INTERVAL") {
            return self.parse_interval_first();
        }
        // Temporal functions that need no parentheses: CURRENT_TIMESTAMP[(0..=6)] and the like.
        const WITH_PRECISION: [&str; 6] = [
            "CURRENT_TIMESTAMP",
            "CURRENT_TIME",
            "LOCALTIME",
            "LOCALTIMESTAMP",
            "UTC_TIME",
            "UTC_TIMESTAMP",
        ];
        let has_fsp = WITH_PRECISION.iter().any(|name| self.is_kw(name));
        if has_fsp || self.is_kw("CURRENT_DATE") || self.is_kw("UTC_DATE") {
            let tok = self.advance()?;
            let TokenKind::Word(name) = tok.kind else {
                unreachable!();
            };
            let mut end = tok.span.end;
            let mut args = Vec::new();
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                if has_fsp && !matches!(self.current.kind, TokenKind::RParen) {
                    let fsp_tok = self.expect_kind("fractional precision (0..=6)", |k| {
                        matches!(k, TokenKind::IntLit(_))
                    })?;
                    let TokenKind::IntLit(fsp) = fsp_tok.kind else {
                        unreachable!();
                    };
                    if fsp > 6 {
                        return Err(SqlError::syntax(
                            format!("Invalid {name} precision {fsp}; expected 0..=6"),
                            Some(fsp_tok.span),
                        ));
                    }
                    args.push(Expr {
                        kind: ExprKind::IntLit(i128::from(fsp as u8)),
                        span: fsp_tok.span,
                    });
                }
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                end = close.span.end;
            }
            return Ok(Expr {
                kind: ExprKind::FuncCall {
                    name: Cow::Borrowed(name),
                    args,
                },
                span: Span::new(tok.span.start, end, tok.span.line, tok.span.column),
            });
        }
        // Stage 7: CURRENT_USER() / CURRENT_USER and CONNECTION_ID().
        if self.is_kw("CURRENT_USER") {
            let tok = self.advance()?;
            let mut end = tok.span.end;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                end = close.span.end;
            }
            return Ok(Expr {
                kind: ExprKind::CurrentUser,
                span: Span::new(tok.span.start, end, tok.span.line, tok.span.column),
            });
        }
        if let TokenKind::Word(w) = self.current.kind
            && w.eq_ignore_ascii_case("CONNECTION_ID")
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let tok = self.advance()?;
            self.advance()?; // '('
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            return Ok(Expr {
                kind: ExprKind::ConnectionId,
                span: Span::new(
                    tok.span.start,
                    close.span.end,
                    tok.span.line,
                    tok.span.column,
                ),
            });
        }

        // EXISTS (SELECT ...)
        if self.is_kw("EXISTS") {
            let ex_tok = self.advance()?;
            let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let query = self.parse_subquery_body(open.span)?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            return Ok(Expr {
                kind: ExprKind::Exists {
                    query: Box::new(query),
                    negated: false,
                },
                span: Span::new(
                    ex_tok.span.start,
                    close.span.end,
                    ex_tok.span.line,
                    ex_tok.span.column,
                ),
            });
        }
        // CAST(expr AS type), CONVERT(expr, type), and CONVERT(expr USING charset)
        if let TokenKind::Word(w) = self.current.kind
            && (w.eq_ignore_ascii_case("CAST") || w.eq_ignore_ascii_case("CONVERT"))
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let is_cast = w.eq_ignore_ascii_case("CAST");
            let fn_tok = self.advance()?;
            let open = self.advance()?; // '('
            self.enter_nesting(open.span)?;
            let inner_res: Result<ExprKind<'a>, SqlError> = (|| {
                let expr = self.parse_expr()?;
                if !is_cast && self.consume_kw("USING")? {
                    let (cs, cs_span) = self.parse_word_or_str("character set name")?;
                    if is_single_byte_charset(&cs) || cs.eq_ignore_ascii_case("utf8mb3") {
                        let cs = Expr {
                            kind: ExprKind::StrLit(cs),
                            span: cs_span,
                        };
                        return Ok(ExprKind::FuncCall {
                            name: Cow::Borrowed("CHARSET LOSSY"),
                            args: vec![expr, cs],
                        });
                    }
                    let charset_binary = if cs.eq_ignore_ascii_case("binary") {
                        true
                    } else if cs.eq_ignore_ascii_case("utf8mb4") || cs.eq_ignore_ascii_case("utf8")
                    {
                        false
                    } else {
                        return Err(SqlError::unknown_charset(&cs, Some(cs_span)));
                    };
                    return Ok(ExprKind::ConvertUsing {
                        expr: Box::new(expr),
                        charset_binary,
                    });
                }
                if is_cast {
                    self.expect_kw("AS")?;
                } else {
                    self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
                }
                let target = self.parse_cast_type()?;
                Ok(ExprKind::Cast {
                    expr: Box::new(expr),
                    target,
                })
            })();
            self.leave_nesting();
            let kind = inner_res?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            return Ok(Expr {
                kind,
                span: Span::new(
                    fn_tok.span.start,
                    close.span.end,
                    fn_tok.span.line,
                    fn_tok.span.column,
                ),
            });
        }
        // DATE_ADD / DATE_SUB / ADDDATE / SUBDATE
        if let TokenKind::Word(w) = self.current.kind
            && (w.eq_ignore_ascii_case("DATE_ADD")
                || w.eq_ignore_ascii_case("DATE_SUB")
                || w.eq_ignore_ascii_case("ADDDATE")
                || w.eq_ignore_ascii_case("SUBDATE"))
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let add = w.eq_ignore_ascii_case("DATE_ADD") || w.eq_ignore_ascii_case("ADDDATE");
            let allow_days_shorthand =
                w.eq_ignore_ascii_case("ADDDATE") || w.eq_ignore_ascii_case("SUBDATE");
            let fn_tok = self.advance()?;
            let open = self.advance()?; // '('
            self.enter_nesting(open.span)?;
            let inner_res: Result<(Expr<'a>, Expr<'a>, IntervalUnit), SqlError> = (|| {
                let base = self.parse_expr()?;
                self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
                if self.is_kw("INTERVAL") || !allow_days_shorthand {
                    let (amount, unit, _) = self.parse_interval_clause()?;
                    Ok((base, amount, unit))
                } else {
                    let days = self.parse_expr()?;
                    Ok((base, days, IntervalUnit::Day))
                }
            })();
            self.leave_nesting();
            let (base, amount, unit) = inner_res?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            return Ok(Expr {
                kind: ExprKind::DateAddSub {
                    base: Box::new(base),
                    amount: Box::new(amount),
                    unit,
                    add,
                },
                span: Span::new(
                    fn_tok.span.start,
                    close.span.end,
                    fn_tok.span.line,
                    fn_tok.span.column,
                ),
            });
        }
        // GROUP_CONCAT([DISTINCT] expr [, expr ...] [ORDER BY expr [ASC|DESC], ...] [SEPARATOR '...'])
        if let TokenKind::Word(w) = self.current.kind
            && w.eq_ignore_ascii_case("GROUP_CONCAT")
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let fn_tok = self.advance()?;
            let open = self.advance()?; // '('
            self.enter_nesting(open.span)?;
            type GroupConcatParts<'b> = (
                bool,
                Vec<Expr<'b>>,
                Vec<OrderByItem<'b>>,
                Option<Cow<'b, str>>,
            );
            let inner_res: Result<GroupConcatParts<'a>, SqlError> = (|| {
                let distinct = self.consume_kw("DISTINCT")?;
                let mut exprs = Vec::with_capacity(1);
                loop {
                    exprs.push(self.parse_expr()?);
                    if matches!(self.current.kind, TokenKind::Comma) {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
                let mut order_by = self.parse_order_by_clause()?;
                for item in &mut order_by {
                    let Some(n) = item.expr.positional_literal() else {
                        continue;
                    };
                    let arg = usize::try_from(n)
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|i| exprs.get(i));
                    let Some(arg) = arg else {
                        return Err(SqlError::unknown_column(
                            &n.to_string(),
                            "order clause",
                            Some(item.expr.span),
                        ));
                    };
                    item.expr = arg.clone();
                }
                let separator = if self.consume_kw("SEPARATOR")? {
                    let tok = self.expect_kind("separator string literal", |k| {
                        matches!(k, TokenKind::StrLit(_))
                    })?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    Some(s)
                } else {
                    None
                };
                Ok((distinct, exprs, order_by, separator))
            })();
            self.leave_nesting();
            let (distinct, exprs, order_by, separator) = inner_res?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            if self.at_over_clause()? {
                return Err(SqlError::unsupported(
                    "This version of RustSQL doesn't yet support 'group_concat as window function'"
                        .to_owned(),
                    Some(fn_tok.span),
                ));
            }
            return Ok(Expr {
                kind: ExprKind::GroupConcat {
                    distinct,
                    exprs,
                    order_by,
                    separator,
                },
                span: Span::new(
                    fn_tok.span.start,
                    close.span.end,
                    fn_tok.span.line,
                    fn_tok.span.column,
                ),
            });
        }
        // Dedicated window functions: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, FIRST_VALUE, LAST_VALUE.
        if let TokenKind::Word(w) = self.current.kind
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let dedicated_win = if w.eq_ignore_ascii_case("ROW_NUMBER") {
                Some((WindowFunc::RowNumber, 0usize, 0usize, "ROW_NUMBER"))
            } else if w.eq_ignore_ascii_case("RANK") {
                Some((WindowFunc::Rank, 0, 0, "RANK"))
            } else if w.eq_ignore_ascii_case("DENSE_RANK") {
                Some((WindowFunc::DenseRank, 0, 0, "DENSE_RANK"))
            } else if w.eq_ignore_ascii_case("LAG") {
                Some((WindowFunc::Lag, 1, 3, "LAG"))
            } else if w.eq_ignore_ascii_case("LEAD") {
                Some((WindowFunc::Lead, 1, 3, "LEAD"))
            } else if w.eq_ignore_ascii_case("FIRST_VALUE") {
                Some((WindowFunc::FirstValue, 1, 1, "FIRST_VALUE"))
            } else if w.eq_ignore_ascii_case("LAST_VALUE") {
                Some((WindowFunc::LastValue, 1, 1, "LAST_VALUE"))
            } else if w.eq_ignore_ascii_case("PERCENT_RANK") {
                Some((WindowFunc::PercentRank, 0, 0, "PERCENT_RANK"))
            } else if w.eq_ignore_ascii_case("CUME_DIST") {
                Some((WindowFunc::CumeDist, 0, 0, "CUME_DIST"))
            } else if w.eq_ignore_ascii_case("NTILE") {
                Some((WindowFunc::Ntile, 1, 1, "NTILE"))
            } else if w.eq_ignore_ascii_case("NTH_VALUE") {
                Some((WindowFunc::NthValue, 2, 2, "NTH_VALUE"))
            } else {
                None
            };
            if let Some((wfunc, min_args, max_args, label)) = dedicated_win {
                let fn_tok = self.advance()?;
                let open = self.advance()?; // '('
                self.enter_nesting(open.span)?;
                let args_res: Result<Vec<Expr<'a>>, SqlError> = (|| {
                    let mut args = Vec::new();
                    if !matches!(self.current.kind, TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if matches!(self.current.kind, TokenKind::Comma) {
                                self.advance()?;
                            } else {
                                break;
                            }
                        }
                    }
                    Ok(args)
                })();
                self.leave_nesting();
                let args = args_res?;
                let _close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                if args.len() < min_args || args.len() > max_args {
                    return Err(SqlError::syntax(
                        format!(
                            "Incorrect parameter count in the call to window function '{label}'"
                        ),
                        Some(fn_tok.span),
                    ));
                }
                self.parse_null_treatment(wfunc, fn_tok.span)?;
                let (over, end_span) = self.parse_over_clause(label, fn_tok.span)?;
                return Ok(Expr {
                    kind: ExprKind::Window {
                        func: wfunc,
                        args,
                        over,
                    },
                    span: Span::new(
                        fn_tok.span.start,
                        end_span.end,
                        fn_tok.span.line,
                        fn_tok.span.column,
                    ),
                });
            }
        }
        // Check for aggregate function calls (and windowed aggregates when followed by OVER (...)):
        // COUNT(*), COUNT([DISTINCT] e), SUM([DISTINCT] e), MIN([DISTINCT] e), MAX([DISTINCT] e),
        // AVG([DISTINCT] e), JSON_ARRAYAGG(e), JSON_OBJECTAGG(k, v).
        if let TokenKind::Word(w) = self.current.kind
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            if w.eq_ignore_ascii_case("JSON_ARRAYAGG") || w.eq_ignore_ascii_case("JSON_OBJECTAGG") {
                let is_object = w.eq_ignore_ascii_case("JSON_OBJECTAGG");
                let fname = if is_object {
                    "JSON_OBJECTAGG"
                } else {
                    "JSON_ARRAYAGG"
                };
                let fn_tok = self.advance()?;
                let open = self.advance()?; // '('
                self.enter_nesting(open.span)?;
                let args_res: Result<Vec<Expr<'a>>, SqlError> = (|| {
                    if self.is_kw("DISTINCT") || matches!(self.current.kind, TokenKind::Star) {
                        return Err(self.unexpected_token("expression"));
                    }
                    let first = self.parse_expr()?;
                    if is_object {
                        self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
                        if self.is_kw("DISTINCT") || matches!(self.current.kind, TokenKind::Star) {
                            return Err(self.unexpected_token("expression"));
                        }
                        let second = self.parse_expr()?;
                        Ok(vec![first, second])
                    } else {
                        Ok(vec![first])
                    }
                })();
                self.leave_nesting();
                let args = args_res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                let func = if is_object {
                    AggFunc::JsonObjectAgg
                } else {
                    AggFunc::JsonArrayAgg
                };
                if self.at_over_clause()? {
                    let (over, end_span) = self.parse_over_clause(fname, fn_tok.span)?;
                    return Ok(Expr {
                        kind: ExprKind::Window {
                            func: WindowFunc::Agg(func),
                            args,
                            over,
                        },
                        span: Span::new(
                            fn_tok.span.start,
                            end_span.end,
                            fn_tok.span.line,
                            fn_tok.span.column,
                        ),
                    });
                }
                return Ok(Expr {
                    kind: ExprKind::Aggregate {
                        func,
                        distinct: false,
                        args,
                    },
                    span: Span::new(
                        fn_tok.span.start,
                        close.span.end,
                        fn_tok.span.line,
                        fn_tok.span.column,
                    ),
                });
            }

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
                StatFunc::from_name(w).map(StatFunc::name)
            };
            if let Some(fname) = func_kind {
                let fn_tok = self.advance()?;
                let open = self.advance()?; // '('
                self.enter_nesting(open.span)?;
                let res: Result<(AggFunc, bool, Vec<Expr<'a>>), SqlError> = if fname == "COUNT"
                    && matches!(self.current.kind, TokenKind::Star)
                {
                    self.advance()?;
                    Ok((AggFunc::CountStar, false, Vec::new()))
                } else {
                    let stat = StatFunc::from_name(fname);
                    let distinct = stat.is_none() && self.consume_kw("DISTINCT")?;
                    let mut arg = self.parse_expr()?;
                    if distinct && fname == "COUNT" && matches!(self.current.kind, TokenKind::Comma)
                    {
                        let mut tallest = self.height;
                        let mut items = vec![arg];
                        while matches!(self.current.kind, TokenKind::Comma) {
                            self.advance()?;
                            items.push(self.parse_expr()?);
                            tallest = tallest.max(self.height);
                        }
                        self.grow(tallest)?;
                        let span = items[0].span;
                        arg = Expr {
                            kind: ExprKind::FuncCall {
                                name: Cow::Borrowed("ROW KEY"),
                                args: items,
                            },
                            span,
                        };
                    }
                    let func = match fname {
                        "COUNT" => AggFunc::Count,
                        "SUM" => AggFunc::Sum,
                        "MIN" => AggFunc::Min,
                        "MAX" => AggFunc::Max,
                        "AVG" => AggFunc::Avg,
                        _ => AggFunc::Stat(stat.expect("an aggregate name")),
                    };
                    Ok((func, distinct, vec![arg]))
                };
                self.leave_nesting();
                let (func, distinct, args) = res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                if self.at_over_clause()? {
                    if distinct {
                        return Err(SqlError::unsupported(
                            format!(
                                "This version of RustSQL doesn't yet support '{fname}(DISTINCT ...) OVER (...)'"
                            ),
                            Some(fn_tok.span),
                        ));
                    }
                    let (over, end_span) = self.parse_over_clause(fname, fn_tok.span)?;
                    let wfunc = match func {
                        AggFunc::CountStar => WindowFunc::CountStar,
                        AggFunc::Count => WindowFunc::Count,
                        AggFunc::Sum => WindowFunc::Sum,
                        AggFunc::Avg => WindowFunc::Avg,
                        AggFunc::Min => WindowFunc::Min,
                        AggFunc::Max => WindowFunc::Max,
                        other => WindowFunc::Agg(other),
                    };
                    return Ok(Expr {
                        kind: ExprKind::Window {
                            func: wfunc,
                            args,
                            over,
                        },
                        span: Span::new(
                            fn_tok.span.start,
                            end_span.end,
                            fn_tok.span.line,
                            fn_tok.span.column,
                        ),
                    });
                }
                return Ok(Expr {
                    kind: ExprKind::Aggregate {
                        func,
                        distinct,
                        args,
                    },
                    span: Span::new(
                        fn_tok.span.start,
                        close.span.end,
                        fn_tok.span.line,
                        fn_tok.span.column,
                    ),
                });
            }

            // General scalar function call: `FUNC(arg1, arg2, ...)` including reserved-keyword
            // MySQL functions (`IF`, `VALUES`, `LEFT`, `RIGHT`, `REPLACE`, `MOD`).
            let blocked_kw = w.eq_ignore_ascii_case("NOT")
                || w.eq_ignore_ascii_case("DIV")
                || w.eq_ignore_ascii_case("XOR")
                || w.eq_ignore_ascii_case("AND")
                || w.eq_ignore_ascii_case("OR")
                || w.eq_ignore_ascii_case("IN")
                || w.eq_ignore_ascii_case("BETWEEN")
                || w.eq_ignore_ascii_case("LIKE")
                || w.eq_ignore_ascii_case("REGEXP")
                || w.eq_ignore_ascii_case("RLIKE")
                || w.eq_ignore_ascii_case("BINARY")
                || w.eq_ignore_ascii_case("CASE")
                || w.eq_ignore_ascii_case("WHEN")
                || w.eq_ignore_ascii_case("THEN")
                || w.eq_ignore_ascii_case("ELSE")
                || w.eq_ignore_ascii_case("END")
                || w.eq_ignore_ascii_case("EXISTS")
                || w.eq_ignore_ascii_case("SELECT")
                || w.eq_ignore_ascii_case("FROM")
                || w.eq_ignore_ascii_case("WHERE");
            if !blocked_kw {
                let fn_tok = self.advance()?;
                let TokenKind::Word(fname) = fn_tok.kind else {
                    unreachable!();
                };
                let open = self.advance()?; // '('
                self.enter_nesting(open.span)?;
                let call_res = self.parse_call_args(fname);
                self.leave_nesting();
                let (name, args) = call_res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                return Ok(Expr {
                    kind: ExprKind::FuncCall {
                        name: Cow::Borrowed(name),
                        args,
                    },
                    span: Span::new(
                        fn_tok.span.start,
                        close.span.end,
                        fn_tok.span.line,
                        fn_tok.span.column,
                    ),
                });
            }
        }

        if let Some(literal) = self.parse_introduced_literal()? {
            return Ok(literal);
        }
        if let Some(literal) = self.parse_temporal_literal()? {
            return Ok(literal);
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
            TokenKind::DecLit(_) => {
                let tok = self.advance()?;
                let TokenKind::DecLit(raw) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::DecLit(Cow::Borrowed(raw)),
                    span: tok.span,
                })
            }
            TokenKind::StrLit(_) => {
                let tok = self.advance()?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                self.join_adjacent_strings(Expr {
                    kind: ExprKind::StrLit(s),
                    span: tok.span,
                })
            }
            TokenKind::HexLit(_) => {
                let tok = self.advance()?;
                let TokenKind::HexLit(bytes) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::HexLit(bytes),
                    span: tok.span,
                })
            }
            TokenKind::BitLit(_, _) => {
                let tok = self.advance()?;
                let TokenKind::BitLit(value, width) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::BitLit(value, width),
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
            TokenKind::At => {
                let (name, var_span) = self.parse_user_var_name()?;
                if matches!(self.current.kind, TokenKind::ColonEq) {
                    let op_tok = self.advance()?;
                    self.enter_nesting(op_tok.span)?;
                    let rhs_res = self.parse_expr();
                    self.leave_nesting();
                    let rhs = rhs_res?;
                    let span =
                        Span::new(var_span.start, rhs.span.end, var_span.line, var_span.column);
                    Ok(Expr {
                        kind: ExprKind::AssignUserVar {
                            name,
                            value: Box::new(rhs),
                        },
                        span,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::UserVar(name),
                        span: var_span,
                    })
                }
            }
            TokenKind::AtAt => {
                let at_tok = self.advance()?;
                let first_tok =
                    self.expect_kind("system variable name", |k| matches!(k, TokenKind::Word(_)))?;
                let TokenKind::Word(first) = first_tok.kind else {
                    unreachable!();
                };
                if matches!(self.current.kind, TokenKind::Dot) {
                    let scope = if first.eq_ignore_ascii_case("SESSION")
                        || first.eq_ignore_ascii_case("LOCAL")
                    {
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
                            name: Cow::Borrowed(name),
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
                            name: Cow::Borrowed(first),
                        },
                        span,
                    })
                }
            }
            TokenKind::Word(_) | TokenKind::QuotedIdent(_) => self.parse_ident_primary(),
            TokenKind::LParen => unreachable!("handled in parse_primary"),
            _ => Err(self.unexpected_token("expression")),
        }
    }

    #[inline(never)]
    fn parse_ident_primary(&mut self) -> Result<Expr<'a>, SqlError> {
        let first = self.parse_ident()?;
        if matches!(self.current.kind, TokenKind::Dot) {
            self.advance()?;
            let second = self.parse_ident()?;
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
                        schema: Some(Box::new(first)),
                        table: Some(second),
                        column: col,
                    },
                    span,
                })
            } else {
                let span = Span::new(
                    first.span.start,
                    second.span.end,
                    first.span.line,
                    first.span.column,
                );
                Ok(Expr {
                    kind: ExprKind::Column {
                        schema: None,
                        table: Some(first),
                        column: second,
                    },
                    span,
                })
            }
        } else {
            let span = first.span;
            Ok(Expr {
                kind: ExprKind::Column {
                    schema: None,
                    table: None,
                    column: first,
                },
                span,
            })
        }
    }

    fn parse_window_frame_bound(&mut self) -> Result<(WindowFrameBound<'a>, Span), SqlError> {
        let start = self.current.span;
        if self.consume_kw("UNBOUNDED")? {
            if self.consume_kw("PRECEDING")? {
                Ok((WindowFrameBound::UnboundedPreceding, start))
            } else if self.consume_kw("FOLLOWING")? {
                Ok((WindowFrameBound::UnboundedFollowing, start))
            } else {
                Err(self.unexpected_token("PRECEDING or FOLLOWING"))
            }
        } else if self.consume_kw("CURRENT")? {
            self.expect_kw("ROW")?;
            Ok((WindowFrameBound::CurrentRow, start))
        } else {
            let offset = if self.is_kw("INTERVAL") {
                let (amount, unit, _) = self.parse_interval_clause()?;
                WindowFrameOffset::Interval {
                    amount: Box::new(amount),
                    unit,
                }
            } else {
                let expr = self.parse_additive()?;
                WindowFrameOffset::Expr(Box::new(expr))
            };
            if self.consume_kw("PRECEDING")? {
                Ok((WindowFrameBound::Preceding(offset), start))
            } else if self.consume_kw("FOLLOWING")? {
                Ok((WindowFrameBound::Following(offset), start))
            } else {
                Err(self.unexpected_token("PRECEDING or FOLLOWING"))
            }
        }
    }

    /// `RESPECT NULLS` and `FROM FIRST`, which are what happens anyway. MySQL does not have the
    /// other choices either.
    #[inline(never)]
    fn parse_null_treatment(&mut self, func: WindowFunc, span: Span) -> Result<(), SqlError> {
        let refuse = |what: &str| {
            Err(SqlError::unsupported(
                format!("This version of RustSQL doesn't yet support '{what}'"),
                Some(span),
            ))
        };
        if func == WindowFunc::NthValue && self.consume_kw("FROM")? {
            if self.consume_kw("LAST")? {
                return refuse("FROM LAST");
            }
            self.expect_kw("FIRST")?;
        }
        if matches!(
            func,
            WindowFunc::Lag
                | WindowFunc::Lead
                | WindowFunc::FirstValue
                | WindowFunc::LastValue
                | WindowFunc::NthValue
        ) {
            if self.consume_kw("IGNORE")? {
                return refuse("IGNORE NULLS");
            }
            if self.consume_kw("RESPECT")? {
                self.expect_kw("NULLS")?;
            }
        }
        Ok(())
    }

    fn parse_over_clause(
        &mut self,
        func_name: &str,
        fn_span: Span,
    ) -> Result<(WindowSpec<'a>, Span), SqlError> {
        if !self.consume_kw("OVER")? {
            return Err(SqlError::syntax(
                format!("Window function '{func_name}' requires an OVER (...) clause"),
                Some(fn_span),
            ));
        }
        if !matches!(self.current.kind, TokenKind::LParen) {
            return self.parse_over_name();
        }
        self.parse_window_definition()
    }

    /// `( [name] [PARTITION BY ...] [ORDER BY ...] [frame] )`.
    fn parse_window_definition(&mut self) -> Result<(WindowSpec<'a>, Span), SqlError> {
        let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        self.enter_nesting(open.span)?;
        let spec_res: Result<WindowSpec<'a>, SqlError> = (|| {
            let base = self.parse_window_base()?;
            let mut partition_by = Vec::new();
            if self.consume_kw("PARTITION")? {
                self.expect_kw("BY")?;
                loop {
                    partition_by.push(self.parse_expr()?);
                    if matches!(self.current.kind, TokenKind::Comma) {
                        self.advance()?;
                    } else {
                        break;
                    }
                }
            }
            let order_by = self.parse_order_by_clause()?;
            if let Some(expr) = partition_by
                .iter()
                .chain(order_by.iter().map(|o| &o.expr))
                .find(|e| e.positional_literal().is_some())
            {
                return Err(SqlError::positional_window_order(Some(expr.span)));
            }
            let frame = if self.is_kw("ROWS") || self.is_kw("RANGE") {
                let unit_span = self.current.span;
                let unit = if self.consume_kw("ROWS")? {
                    WindowFrameUnit::Rows
                } else {
                    self.expect_kw("RANGE")?;
                    WindowFrameUnit::Range
                };
                let (start, start_span, end, end_span) = if self.consume_kw("BETWEEN")? {
                    let (s, ss) = self.parse_window_frame_bound()?;
                    self.expect_kw("AND")?;
                    let (e, es) = self.parse_window_frame_bound()?;
                    (s, ss, e, es)
                } else {
                    let (s, ss) = self.parse_window_frame_bound()?;
                    (s, ss, WindowFrameBound::CurrentRow, ss)
                };
                if matches!(start, WindowFrameBound::UnboundedFollowing) {
                    return Err(SqlError::window_frame_error(
                        "Window frame start cannot be UNBOUNDED FOLLOWING",
                        Some(start_span),
                    ));
                }
                if matches!(end, WindowFrameBound::UnboundedPreceding) {
                    return Err(SqlError::window_frame_error(
                        "Window frame end cannot be UNBOUNDED PRECEDING",
                        Some(end_span),
                    ));
                }
                if (matches!(start, WindowFrameBound::CurrentRow)
                    && matches!(end, WindowFrameBound::Preceding(_)))
                    || (matches!(start, WindowFrameBound::Following(_))
                        && matches!(
                            end,
                            WindowFrameBound::Preceding(_) | WindowFrameBound::CurrentRow
                        ))
                {
                    return Err(SqlError::window_frame_error(
                        "Window frame start cannot be after window frame end",
                        Some(start_span),
                    ));
                }
                if unit == WindowFrameUnit::Rows {
                    let is_interval = |b: &WindowFrameBound<'_>| {
                        matches!(
                            b,
                            WindowFrameBound::Preceding(WindowFrameOffset::Interval { .. })
                                | WindowFrameBound::Following(WindowFrameOffset::Interval { .. })
                        )
                    };
                    if is_interval(&start) || is_interval(&end) {
                        return Err(SqlError::window_frame_error(
                            "ROWS window frame does not accept INTERVAL bounds",
                            Some(unit_span),
                        ));
                    }
                }
                Some(WindowFrame { unit, start, end })
            } else {
                None
            };
            Ok(WindowSpec {
                base,
                partition_by,
                order_by,
                frame,
            })
        })();
        self.leave_nesting();
        let spec = spec_res?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok((spec, close.span))
    }

    fn parse_cast_type(&mut self) -> Result<CastType, SqlError> {
        if self.consume_kw("YEAR")? {
            Ok(CastType::Year)
        } else if self.consume_kw("SIGNED")? {
            let _ = self.consume_kw("INTEGER")? || self.consume_kw("INT")?;
            Ok(CastType::Signed)
        } else if self.consume_kw("UNSIGNED")? {
            let _ = self.consume_kw("INTEGER")? || self.consume_kw("INT")?;
            Ok(CastType::Unsigned)
        } else if self.consume_kw("DECIMAL")? || self.consume_kw("NUMERIC")? {
            let (precision, scale) = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let p_tok =
                    self.expect_kind("DECIMAL precision", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(raw_p) = p_tok.kind else {
                    unreachable!();
                };
                if raw_p == 0 || raw_p > u128::from(crate::types::MAX_DECIMAL_PRECISION) {
                    return Err(SqlError::syntax(
                        format!(
                            "Invalid DECIMAL precision {raw_p}; expected 1..={}",
                            crate::types::MAX_DECIMAL_PRECISION
                        ),
                        Some(p_tok.span),
                    ));
                }
                let p = raw_p as u8;
                let s = if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                    let s_tok =
                        self.expect_kind("DECIMAL scale", |k| matches!(k, TokenKind::IntLit(_)))?;
                    let TokenKind::IntLit(raw_s) = s_tok.kind else {
                        unreachable!();
                    };
                    if raw_s > u128::from(p) || raw_s > u128::from(crate::types::MAX_DECIMAL_SCALE)
                    {
                        return Err(SqlError::syntax(
                            format!(
                                "Invalid DECIMAL scale {raw_s}; expected 0..={}",
                                p.min(crate::types::MAX_DECIMAL_SCALE)
                            ),
                            Some(s_tok.span),
                        ));
                    }
                    raw_s as u8
                } else {
                    0
                };
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                (p, s)
            } else {
                (10, 0)
            };
            Ok(CastType::Decimal { precision, scale })
        } else if self.consume_kw("CHAR")?
            || self.consume_kw("NCHAR")?
            || self.consume_kw("VARCHAR")?
        {
            let max_len = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("CHAR length", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(n) = tok.kind else {
                    unreachable!();
                };
                let len = u32::try_from(n).map_err(|_| {
                    SqlError::syntax(format!("CHAR length out of range: {n}"), Some(tok.span))
                })?;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                Some(len)
            } else {
                None
            };
            let charset = if self.consume_kw("CHARACTER")? {
                self.expect_kw("SET")?;
                Some(self.parse_word_or_str("character set name")?)
            } else if self.consume_kw("CHARSET")? {
                Some(self.parse_word_or_str("character set name")?)
            } else {
                None
            };
            match charset {
                None => Ok(CastType::Char(max_len)),
                Some((name, _)) if name.eq_ignore_ascii_case("binary") => {
                    Ok(CastType::Binary(max_len))
                }
                Some((name, _))
                    if ["utf8mb4", "utf8mb3", "utf8", "ascii", "latin1"]
                        .iter()
                        .any(|known| name.eq_ignore_ascii_case(known)) =>
                {
                    Ok(CastType::Char(max_len))
                }
                Some((name, span)) => Err(SqlError::unknown_charset(&name, Some(span))),
            }
        } else if self.consume_kw("BINARY")? {
            let max_len = if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok =
                    self.expect_kind("BINARY length", |k| matches!(k, TokenKind::IntLit(_)))?;
                let TokenKind::IntLit(n) = tok.kind else {
                    unreachable!();
                };
                let max_bytes = crate::storage::format::MAX_CAST_BINARY_BYTES;
                let len = u32::try_from(n)
                    .ok()
                    .filter(|&v| (v as usize) <= max_bytes)
                    .ok_or_else(|| {
                        SqlError::syntax(
                            format!("BINARY length out of range: {n} (max {max_bytes})"),
                            Some(tok.span),
                        )
                    })?;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                Some(len)
            } else {
                None
            };
            Ok(CastType::Binary(max_len))
        } else if self.consume_kw("TIME")? {
            let mut fsp_val = 0u8;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("TIME fractional precision", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(fsp) = tok.kind else {
                    unreachable!();
                };
                if fsp > 6 {
                    return Err(SqlError::syntax(
                        format!("Invalid TIME precision {fsp}; expected 0..=6"),
                        Some(tok.span),
                    ));
                }
                fsp_val = fsp as u8;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok(CastType::Time(fsp_val))
        } else if self.consume_kw("DOUBLE")? {
            let _ = self.consume_kw("PRECISION")?;
            Ok(CastType::Double)
        } else if self.consume_kw("FLOAT")? || self.consume_kw("REAL")? {
            Ok(CastType::Double)
        } else if self.consume_kw("DATE")? {
            Ok(CastType::Date)
        } else if self.consume_kw("DATETIME")? {
            let mut precision = 0;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.advance()?;
                let tok = self.expect_kind("DATETIME fractional precision", |k| {
                    matches!(k, TokenKind::IntLit(_))
                })?;
                let TokenKind::IntLit(fsp) = tok.kind else {
                    unreachable!();
                };
                if fsp > 6 {
                    return Err(SqlError::syntax(
                        format!("Invalid DATETIME precision {fsp}; expected 0..=6"),
                        Some(tok.span),
                    ));
                }
                precision = fsp as u8;
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            Ok(CastType::DateTime(precision))
        } else if self.consume_kw("JSON")? {
            Ok(CastType::Json)
        } else {
            Err(self.unexpected_token(
                "CAST target type (SIGNED, UNSIGNED, DECIMAL, CHAR, DOUBLE, FLOAT, DATE, DATETIME, JSON)",
            ))
        }
    }
}

/// The character sets a database can default to; `utf8` and `utf8mb3` are stored as `utf8mb4`.
fn is_database_charset(name: &str) -> bool {
    ["utf8mb4", "utf8mb3", "utf8", "binary"]
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

/// A character set other than UTF-8 that text can be converted to with `?` for what it lacks.
fn is_single_byte_charset(name: &str) -> bool {
    name.eq_ignore_ascii_case("latin1") || name.eq_ignore_ascii_case("ascii")
}

#[cfg(test)]
mod stack_and_ast_tests {
    use super::*;

    #[test]
    fn deep_nested_parens_stay_within_256kib_stack() {
        // Guard against macOS debug stack overflows (`e03_parser_corpus_and_regressions`):
        // verify AST enum sizes stay compact AND deeply nested parenthesized expressions parse
        // cleanly (never overflowing) even on a tight 256 KiB stack (8x smaller than macOS's
        // default 2 MiB test thread stack).
        assert!(
            std::mem::size_of::<Statement<'_>>() <= 256,
            "Statement grew too large: {} bytes",
            std::mem::size_of::<Statement<'_>>()
        );
        assert!(
            std::mem::size_of::<Expr<'_>>() <= 256,
            "Expr grew too large: {} bytes",
            std::mem::size_of::<Expr<'_>>()
        );

        let handle = std::thread::Builder::new()
            .name("parser-small-stack".to_owned())
            .stack_size(256 * 1024)
            .spawn(|| {
                let cfg = SessionConfig::default();
                // MySQL 8.4 accepts 96 nested parentheses; consecutive ones cost no recursion.
                for n in [1, 8, 16, 24, 96] {
                    let s = format!("SELECT {}1{};", "(".repeat(n), ")".repeat(n));
                    assert!(parse_statement(&s, &cfg).is_ok());
                }
                let over = MAX_EXPR_DEPTH + 1;
                let too_deep = format!("SELECT {}1{};", "(".repeat(over), ")".repeat(over));
                let long = SessionConfig {
                    max_sql_bytes: too_deep.len(),
                    ..SessionConfig::default()
                };
                assert_eq!(parse_statement(&too_deep, &long).unwrap_err().errno, 1436);

                // Verify operator precedence inside nested parentheses is preserved identically.
                assert!(parse_statement("SELECT ((1 + 2) * (3 + 4)) + 5;", &cfg).is_ok());
                assert!(parse_statement("SELECT 1 + ((2) * 3) * 4;", &cfg).is_ok());
                assert!(parse_statement("SELECT ((@x := 1) + 2);", &cfg).is_ok());

                let mut sess = crate::session::Session::with_config(SessionConfig {
                    no_backslash_escapes: true,
                    ..SessionConfig::default()
                });
                assert!(
                    sess.execute_one(r"SELECT 'x\' /*!80000 , 1 */ -- ';")
                        .is_ok()
                );
            })
            .expect("spawn small-stack thread");
        handle
            .join()
            .expect("parser and executor must not overflow a 256 KiB thread stack");
    }

    #[test]
    fn block_t_parser_syntax_and_ast() {
        let cfg = SessionConfig::default();

        // 1. Comment-only vs pure empty/whitespace SQL.
        assert_eq!(
            parse_statement("-- MySQL dump 10.13", &cfg).unwrap(),
            Statement::EmptyComment
        );
        assert_eq!(
            parse_statement("# comment line", &cfg).unwrap(),
            Statement::EmptyComment
        );
        assert_eq!(
            parse_statement("/* block comment */", &cfg).unwrap(),
            Statement::EmptyComment
        );
        assert_eq!(
            parse_statement("/*!99999 SET @x = 1 */;", &cfg).unwrap(),
            Statement::EmptyComment
        );
        assert_eq!(parse_statement("", &cfg).unwrap_err().errno, 1065);
        assert_eq!(parse_statement("   \t\n ", &cfg).unwrap_err().errno, 1065);
        assert_eq!(parse_statement(";", &cfg).unwrap_err().errno, 1065);
        assert_eq!(
            parse_statement("/* c */; SELECT 1;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );

        // 2. CREATE TABLE options loop + BLOB(N) + CURRENT_TIMESTAMP(fsp).
        let stmt = parse_statement(
            "CREATE TABLE t (id INT PRIMARY KEY, data BLOB(64), ts DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)) \
             ENGINE=InnoDB AUTO_INCREMENT=10 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='hi' ROW_FORMAT=DYNAMIC;",
            &cfg,
        )
        .unwrap();
        let Statement::CreateTable(ct) = stmt else {
            panic!("expected CreateTable");
        };
        assert_eq!(ct.auto_increment_start, Some(10));
        assert!(
            parse_statement(
                "CREATE TABLE t (id INT) DEFAULT CHARACTER SET utf8mb4, COLLATE = utf8mb4_0900_ai_ci, ENGINE = RustSQL, ROW_FORMAT = DEFAULT;",
                &cfg
            )
            .is_ok()
        );
        assert_eq!(
            parse_statement("CREATE TABLE t (id INT) ENGINE=MyISAM;", &cfg)
                .unwrap_err()
                .errno,
            1235
        );
        assert_eq!(
            parse_statement("CREATE TABLE t (id INT) CHARSET=koi8r;", &cfg)
                .unwrap_err()
                .errno,
            1115
        );
        assert_eq!(
            parse_statement("CREATE TABLE t (id INT) COLLATE=utf8mb4_bogus_ci;", &cfg)
                .unwrap_err()
                .errno,
            1273
        );
        // MySQL 8.4 takes `BLOB(0)` and makes a TINYBLOB of it.
        assert!(parse_statement("CREATE TABLE t (b BLOB(0));", &cfg).is_ok());
        assert_eq!(
            parse_statement(
                "CREATE TABLE t (ts DATETIME DEFAULT CURRENT_TIMESTAMP(7));",
                &cfg
            )
            .unwrap_err()
            .errno,
            1064
        );
        assert!(parse_statement("SELECT CURRENT_TIMESTAMP(3);", &cfg).is_ok());
        assert_eq!(
            parse_statement("SELECT CURRENT_TIMESTAMP(7);", &cfg)
                .unwrap_err()
                .errno,
            1064
        );

        // 3. DEFAULT value keyword in INSERT / UPDATE / ON DUPLICATE KEY UPDATE, rejected in SELECT.
        let Statement::Insert(ins) = parse_statement(
            "INSERT INTO t (a, b) VALUES (DEFAULT, 1), (2, DEFAULT) AS new ON DUPLICATE KEY UPDATE a = DEFAULT, b = new.b;",
            &cfg,
        )
        .unwrap()
        else {
            panic!("expected Insert");
        };
        assert_eq!(ins.row_alias.as_ref().map(|i| i.name.as_ref()), Some("new"));
        let InsertSource::Values(rows) = ins.source else {
            panic!("expected Values");
        };
        assert!(matches!(rows[0][0].kind, ExprKind::DefaultVal));
        assert!(matches!(rows[1][1].kind, ExprKind::DefaultVal));
        assert!(matches!(
            ins.on_duplicate[0].value.kind,
            ExprKind::DefaultVal
        ));
        let Statement::Update(upd) =
            parse_statement("UPDATE t SET a = DEFAULT, b = 2 WHERE id = 1;", &cfg).unwrap()
        else {
            panic!("expected Update");
        };
        assert!(matches!(
            upd.assignments[0].value.kind,
            ExprKind::DefaultVal
        ));
        assert_eq!(
            parse_statement("SELECT DEFAULT;", &cfg).unwrap_err().errno,
            1064
        );

        // 4. LATERAL derived tables + JSON_ARRAYAGG / JSON_OBJECTAGG.
        let Statement::Select(sel) = parse_statement(
            "SELECT u.id, j.arr FROM users u \
             LEFT JOIN LATERAL (SELECT JSON_ARRAYAGG(o.id) AS arr, JSON_OBJECTAGG(o.k, o.v) AS obj FROM orders o WHERE o.uid = u.id) AS j ON TRUE;",
            &cfg,
        )
        .unwrap()
        else {
            panic!("expected Select");
        };
        assert!(!sel.from.as_ref().unwrap().lateral);
        assert!(sel.joins[0].table.lateral);
        assert_eq!(
            parse_statement("SELECT * FROM LATERAL users;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );
        assert_eq!(
            parse_statement("SELECT JSON_ARRAYAGG(DISTINCT x) FROM t;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );
        assert_eq!(
            parse_statement("SELECT JSON_ARRAYAGG(*) FROM t;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );
        assert_eq!(
            parse_statement("SELECT JSON_OBJECTAGG(k) FROM t;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );
        assert_eq!(
            parse_statement("SELECT JSON_OBJECTAGG(k, v, extra) FROM t;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );

        // 5. Unary BINARY precedence and usage.
        let Statement::Select(bin_sel) = parse_statement(
            "SELECT BINARY a = BINARY b FROM t ORDER BY BINARY a DESC;",
            &cfg,
        )
        .unwrap() else {
            panic!("expected Select");
        };
        let SelectProjectionItem::Expr { expr, .. } = &bin_sel.projection[0] else {
            panic!("expected Expr");
        };
        assert!(matches!(
            &expr.kind,
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } if matches!(left.kind, ExprKind::UnaryBinary(_))
                && matches!(right.kind, ExprKind::UnaryBinary(_))
        ));
        assert!(matches!(
            bin_sel.order_by[0].expr.kind,
            ExprKind::UnaryBinary(_)
        ));
        assert!(
            parse_statement(
                "SELECT DISTINCT BINARY table_info.table_name AS table_name FROM information_schema.tables AS table_info;",
                &cfg
            )
            .is_ok()
        );

        // 6. SQL_NO_CACHE, START TRANSACTION WITH CONSISTENT SNAPSHOT, SHOW VARIABLES / TABLE STATUS, LOCK / UNLOCK, ALTER DISABLE/ENABLE KEYS.
        assert!(parse_statement("SELECT /*!40001 SQL_NO_CACHE */ * FROM t;", &cfg).is_ok());
        assert_eq!(
            parse_statement(
                "START TRANSACTION /*!40100 WITH CONSISTENT SNAPSHOT */;",
                &cfg
            )
            .unwrap(),
            Statement::BeginConsistentSnapshot
        );
        assert_eq!(
            parse_statement("SHOW GLOBAL VARIABLES LIKE 'sql_mode';", &cfg).unwrap(),
            Statement::ShowVariables {
                global: true,
                like: Some("sql_mode".to_owned()),
            }
        );
        assert!(matches!(
            parse_statement("SHOW TABLE STATUS FROM mydb LIKE 'u%';", &cfg).unwrap(),
            Statement::ShowTableStatus {
                database: Some(_),
                like: Some(_),
            }
        ));
        let Statement::LockTables(locks) = parse_statement(
            "LOCK TABLES t1 AS a READ LOCAL, t2 LOW_PRIORITY WRITE;",
            &cfg,
        )
        .unwrap() else {
            panic!("expected LockTables");
        };
        assert_eq!(locks.len(), 2);
        assert!(!locks[0].write);
        assert_eq!(locks[0].alias.as_ref().map(|i| i.name.as_ref()), Some("a"));
        assert!(locks[1].write);
        assert!(locks[1].alias.is_none());
        assert_eq!(
            parse_statement("UNLOCK TABLES;", &cfg).unwrap(),
            Statement::UnlockTables
        );
        assert!(matches!(
            parse_statement("/*!40000 ALTER TABLE `users` DISABLE KEYS */;", &cfg).unwrap(),
            Statement::AlterTable(a) if matches!(a.actions.as_slice(), [AlterTableAction::DisableKeys])
        ));
        assert!(matches!(
            parse_statement("/*!40000 ALTER TABLE `users` ENABLE KEYS */;", &cfg).unwrap(),
            Statement::AlterTable(a) if matches!(a.actions.as_slice(), [AlterTableAction::EnableKeys])
        ));

        // 7. mysqldump 3-comment CREATE VIEW with parenthesized join & clean definition_sql.
        let dump_view = "/*!50001 CREATE ALGORITHM=UNDEFINED */\n\
            /*!50013 DEFINER=`root`@`127.0.0.1` SQL SECURITY DEFINER */\n\
            /*!50001 VIEW `user_order_totals` AS select `u`.`id` AS `id`,_utf8mb4'ok' AS `st` from (`users` `u` left join `orders` `o` on((`o`.`user_id` = `u`.`id`))) */;";
        let Statement::CreateView(cv) = parse_statement(dump_view, &cfg).unwrap() else {
            panic!("expected CreateView");
        };
        assert!(!cv.definition_sql.contains("*/"));
        assert!(cv.definition_sql.starts_with("select"));

        // 8. Unified multi-assignment SET + GLOBAL rejection.
        let Statement::Set(SetStmt::Assignments(items)) = parse_statement(
            "SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0, autocommit=ON, character_set_client=utf8mb4, time_zone=DEFAULT;",
            &cfg,
        )
        .unwrap()
        else {
            panic!("expected SetStmt::Assignments");
        };
        assert_eq!(items.len(), 5);
        assert!(matches!(items[0].target, SetAssignmentTarget::UserVar(_)));
        assert!(matches!(
            items[1].target,
            SetAssignmentTarget::SysVar {
                scope: SetScope::Session,
                ..
            }
        ));
        assert!(matches!(items[2].value, SetAssignmentValue::Ident(ref w) if w == "ON"));
        assert!(matches!(items[3].value, SetAssignmentValue::Ident(ref w) if w == "utf8mb4"));
        assert!(matches!(items[4].value, SetAssignmentValue::Default));
        assert!(
            parse_statement(
                "SET SESSION NET_READ_TIMEOUT= 86400, SESSION NET_WRITE_TIMEOUT= 86400;",
                &cfg
            )
            .is_ok()
        );
        // Block O: SET GLOBAL now parses (executor enforces per-variable GLOBAL support).
        let g1 = parse_statement("SET GLOBAL autocommit = 1;", &cfg).unwrap();
        let Statement::Set(SetStmt::Assignments(gitems)) = g1 else {
            panic!("expected SET assignments");
        };
        assert!(matches!(
            gitems[0].target,
            SetAssignmentTarget::SysVar {
                scope: SetScope::Global,
                ..
            }
        ));
        let g2 = parse_statement("SET @@GLOBAL.sql_mode = '';", &cfg).unwrap();
        let Statement::Set(SetStmt::Assignments(gitems2)) = g2 else {
            panic!("expected SET assignments");
        };
        assert!(matches!(
            gitems2[0].target,
            SetAssignmentTarget::SysVar {
                scope: SetScope::Global,
                ..
            }
        ));
        let g3 = parse_statement("SET @a = 1, GLOBAL autocommit = 1;", &cfg).unwrap();
        let Statement::Set(SetStmt::Assignments(gitems3)) = g3 else {
            panic!("expected SET assignments");
        };
        assert!(matches!(
            gitems3[1].target,
            SetAssignmentTarget::SysVar {
                scope: SetScope::Global,
                ..
            }
        ));
        assert!(parse_statement("SET SESSION sql_mode = '';", &cfg).is_ok());

        // 9. FK referential actions in both orders + Prisma/SQLAlchemy idioms.
        assert!(
            parse_statement(
                "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE CASCADE ON DELETE SET NULL;",
                &cfg
            )
            .is_ok()
        );
        assert!(
            parse_statement(
                "SELECT COUNT(`id`) AS `_count$id`, IF(column_comment = '', NULL, column_comment) FROM (SELECT `id`, column_comment FROM `users`) AS `sub`;",
                &cfg
            )
            .is_ok()
        );

        // 10. Parameterized LIMIT / OFFSET / comma-LIMIT and multi-action ALTER TABLE.
        let (stmt, n) = parse_statement_with_param_count(
            "SELECT id FROM User WHERE id = ? LIMIT ? OFFSET ?;",
            &cfg,
        )
        .unwrap();
        assert_eq!(n, 3);
        let Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        let lim = sel.limit.expect("limit");
        assert!(matches!(lim.count, LimitParam::Placeholder(1, _)));
        assert!(matches!(lim.offset, LimitParam::Placeholder(2, _)));
        assert!(lim.try_static().is_none());

        let (stmt, n) =
            parse_statement_with_param_count("SELECT id FROM User WHERE id = ? LIMIT ?, ?;", &cfg)
                .unwrap();
        assert_eq!(n, 3);
        let Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        let lim = sel.limit.expect("limit");
        assert!(matches!(lim.offset, LimitParam::Placeholder(1, _)));
        assert!(matches!(lim.count, LimitParam::Placeholder(2, _)));

        let (stmt, n) =
            parse_statement_with_param_count("UPDATE User SET active = ? LIMIT ?;", &cfg).unwrap();
        assert_eq!(n, 2);
        assert!(matches!(
            stmt,
            Statement::Update(u) if matches!(u.limit, Some(LimitParam::Placeholder(1, _)))
        ));

        let (stmt, n) =
            parse_statement_with_param_count("DELETE FROM User WHERE id = ? LIMIT ?;", &cfg)
                .unwrap();
        assert_eq!(n, 2);
        assert!(matches!(
            stmt,
            Statement::Delete(d) if matches!(d.limit, Some(LimitParam::Placeholder(1, _)))
        ));

        let Statement::AlterTable(alter) = parse_statement(
            "ALTER TABLE User MODIFY COLUMN active BOOLEAN NOT NULL DEFAULT true, MODIFY COLUMN createdAt DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3);",
            &cfg,
        )
        .unwrap()
        else {
            panic!("expected AlterTable");
        };
        assert_eq!(alter.actions.len(), 2);
        assert!(matches!(
            alter.actions[0],
            AlterTableAction::ModifyColumn(_)
        ));
        assert!(matches!(
            alter.actions[1],
            AlterTableAction::ModifyColumn(_)
        ));
        assert_eq!(
            parse_statement("ALTER TABLE User ADD COLUMN a INT,;", &cfg)
                .unwrap_err()
                .errno,
            1064
        );
    }

    #[test]
    fn parenthesized_comma_join_followed_by_explicit_join_rejected() {
        let cfg = SessionConfig::default();
        for sql in [
            "SELECT * FROM (a, b) RIGHT JOIN c ON TRUE;",
            "SELECT * FROM (a, b) LEFT JOIN c ON TRUE;",
            "SELECT * FROM (a, b) LEFT OUTER JOIN c ON TRUE;",
            "SELECT * FROM (a, b) RIGHT OUTER JOIN c ON TRUE;",
            "SELECT * FROM (a, b) INNER JOIN c ON TRUE;",
            "SELECT * FROM (a, b) CROSS JOIN c;",
            "SELECT * FROM (a, b) JOIN c ON TRUE;",
            "SELECT * FROM ((a, b)) RIGHT JOIN c ON TRUE;",
            "SELECT * FROM (((a, b))) LEFT JOIN c ON TRUE;",
            "SELECT * FROM ((a, b), c) RIGHT JOIN d ON TRUE;",
            "SELECT * FROM (a JOIN b ON a.id = b.id, c) RIGHT JOIN d ON TRUE;",
            "SELECT * FROM ((a, b) RIGHT JOIN c ON TRUE);",
        ] {
            let err = parse_statement(sql, &cfg).expect_err(sql);
            assert_eq!(err.errno, 1235, "expected 1235 for: {sql}");
        }

        // Normal MySQL SHOW CREATE VIEW parenthesized joins without comma-then-JOIN continue to work.
        for sql in [
            "SELECT * FROM (users u LEFT JOIN orders o ON o.user_id = u.id);",
            "SELECT * FROM ((a JOIN b ON a.id = b.id) LEFT JOIN c ON c.id = b.id);",
            "SELECT * FROM (a LEFT JOIN b ON a.id = b.id) RIGHT JOIN c ON c.id = a.id;",
            "SELECT * FROM (a, b);",
            "SELECT * FROM (a, b), c;",
            "SELECT * FROM ((a, b)), c;",
        ] {
            assert!(parse_statement(sql, &cfg).is_ok(), "expected Ok for: {sql}");
        }
    }

    #[test]
    fn current_timestamp_fsp_preserved_in_ast() {
        let cfg = SessionConfig::default();
        let Statement::CreateTable(ct) = parse_statement(
            "CREATE TABLE t (a DATETIME DEFAULT CURRENT_TIMESTAMP, b DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3), c DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6), d TIMESTAMP(4) DEFAULT CURRENT_TIMESTAMP(4));",
            &cfg,
        )
        .unwrap()
        else {
            panic!("expected CreateTable");
        };
        assert_eq!(ct.columns[0].temporal_fsp, 0);
        assert!(ct.columns[0].default_current_timestamp);
        assert_eq!(ct.columns[0].default_current_timestamp_fsp, 0);
        assert_eq!(ct.columns[1].temporal_fsp, 3);
        assert!(ct.columns[1].default_current_timestamp);
        assert_eq!(ct.columns[1].default_current_timestamp_fsp, 3);
        assert_eq!(ct.columns[2].temporal_fsp, 6);
        assert!(ct.columns[2].default_current_timestamp);
        assert_eq!(ct.columns[2].default_current_timestamp_fsp, 6);
        assert_eq!(ct.columns[3].temporal_fsp, 4);
        assert!(ct.columns[3].default_current_timestamp);
        assert_eq!(ct.columns[3].default_current_timestamp_fsp, 4);

        let Statement::Select(sel) = parse_statement(
            "SELECT CURRENT_TIMESTAMP, CURRENT_TIMESTAMP(), CURRENT_TIMESTAMP(3);",
            &cfg,
        )
        .unwrap() else {
            panic!("expected Select");
        };
        let extract = |idx: usize| match &sel.projection[idx] {
            SelectProjectionItem::Expr { expr, .. } => match &expr.kind {
                ExprKind::FuncCall { name, args } => {
                    (name.clone(), args.len(), args.first().map(|e| &e.kind))
                }
                other => panic!("unexpected expr {other:?}"),
            },
            other => panic!("unexpected proj {other:?}"),
        };
        assert_eq!(extract(0).1, 0);
        assert_eq!(extract(1).1, 0);
        let (_, argc, first_kind) = extract(2);
        assert_eq!(argc, 1);
        assert!(matches!(first_kind, Some(ExprKind::IntLit(3))));
    }

    #[test]
    fn set_global_transaction_and_at_at_scope_chaining() {
        let cfg = SessionConfig::default();

        parse_statement(
            "SET GLOBAL TRANSACTION ISOLATION LEVEL READ COMMITTED;",
            &cfg,
        )
        .expect("MySQL accepts SET GLOBAL TRANSACTION");

        // Chained scopes like @@GLOBAL.SESSION.var must be rejected as syntax errors.
        let err = parse_statement("SET @@GLOBAL.SESSION.long_query_time = 1;", &cfg)
            .expect_err("malformed double scope must be rejected");
        assert_eq!(err.errno, 1064);

        // @@GLOBAL.PERSIST must NOT mis-trigger the @@PERSIST scope branch.
        let Statement::Set(SetStmt::Assignments(items)) =
            parse_statement("SET @@GLOBAL.PERSIST = 1;", &cfg).expect("parses as global sysvar")
        else {
            panic!("expected Set::Assignments");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("PERSIST"),
                scope: SetScope::Global,
            }
        );

        // Block N1: @@PERSIST and @@PERSIST_ONLY now parse with their respective SetScope.
        let Statement::Set(SetStmt::Assignments(pitems)) = parse_statement(
            "SET @@PERSIST.long_query_time = 1, @@PERSIST_ONLY.max_connections = 50;",
            &cfg,
        )
        .expect("parses @@PERSIST and @@PERSIST_ONLY") else {
            panic!("expected Set::Assignments");
        };
        assert_eq!(
            pitems[0].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("long_query_time"),
                scope: SetScope::Persist,
            }
        );
        assert_eq!(
            pitems[1].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("max_connections"),
                scope: SetScope::PersistOnly,
            }
        );

        // Valid GLOBAL / SESSION / PERSIST sticky keyword scope assignments parse accurately.
        let Statement::Set(SetStmt::Assignments(items)) = parse_statement(
            "SET @@GLOBAL.long_query_time = 1, @@SESSION.long_query_time = 2, GLOBAL long_query_time = 3;",
            &cfg,
        )
        .expect("valid scoped SET assignments") else {
            panic!("expected Set::Assignments");
        };
        assert_eq!(
            items[0].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("long_query_time"),
                scope: SetScope::Global,
            }
        );
        assert_eq!(
            items[1].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("long_query_time"),
                scope: SetScope::Session,
            }
        );
        assert_eq!(
            items[2].target,
            SetAssignmentTarget::SysVar {
                name: Cow::Borrowed("long_query_time"),
                scope: SetScope::Global,
            }
        );
    }
}
