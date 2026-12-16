use std::borrow::Cow;

use crate::error::Span;
use crate::types::ColumnType;

/// Identifier carrying its decoded name, whether it was backtick-quoted, and source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident<'a> {
    pub name: Cow<'a, str>,
    pub quoted: bool,
    pub span: Span,
}

/// Parsed SQL statement (Stage 1 DML/DDL + Stage 2 startup/session + Stage 4 transactions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement<'a> {
    Select(SelectStmt<'a>),
    CreateTable(CreateTableStmt<'a>),
    Insert(InsertStmt<'a>),
    Update(UpdateStmt<'a>),
    Delete(DeleteStmt<'a>),
    Set(SetStmt<'a>),
    ShowWarnings,
    ShowCreateTable(Ident<'a>),
    Use(Ident<'a>),
    Begin,
    Commit,
    Rollback,
}

/// Optional scope qualifier for a system variable reference (`@@SESSION.x` / `@@GLOBAL.x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysVarScope {
    Session,
    Global,
}

/// Supported `SET` statements in Stage 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetStmt<'a> {
    SqlMode {
        value: Cow<'a, str>,
        span: Span,
    },
    TimeZone {
        value: Cow<'a, str>,
        span: Span,
    },
    Names {
        charset: Cow<'a, str>,
        collation: Option<Cow<'a, str>>,
        span: Span,
    },
    TransactionIsolation {
        level: String,
        span: Span,
    },
    Autocommit {
        value: AutocommitValue<'a>,
        span: Span,
    },
}

/// Value provided to `SET [SESSION] autocommit = ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutocommitValue<'a> {
    Int(i128),
    Ident(&'a str),
    Str(Cow<'a, str>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectItem<'a> {
    pub expr: Expr<'a>,
    pub raw_text: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhereEq<'a> {
    pub column: Ident<'a>,
    pub value: Expr<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderBy<'a> {
    pub column: Ident<'a>,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectStmt<'a> {
    pub projection: Vec<SelectItem<'a>>,
    pub from: Option<Ident<'a>>,
    pub where_clause: Option<WhereEq<'a>>,
    pub order_by: Option<OrderBy<'a>>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDefAst<'a> {
    pub name: Ident<'a>,
    pub col_type: ColumnType,
    pub not_null: bool,
    pub primary_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTableStmt<'a> {
    pub table: Ident<'a>,
    pub columns: Vec<ColumnDefAst<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertStmt<'a> {
    pub table: Ident<'a>,
    pub columns: Vec<Ident<'a>>,
    pub rows: Vec<Vec<Expr<'a>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment<'a> {
    pub column: Ident<'a>,
    pub value: Expr<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateStmt<'a> {
    pub table: Ident<'a>,
    pub assignments: Vec<Assignment<'a>>,
    pub where_clause: Option<WhereEq<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteStmt<'a> {
    pub table: Ident<'a>,
    pub where_clause: Option<WhereEq<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr<'a> {
    pub kind: ExprKind<'a>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind<'a> {
    IntLit(i128),
    StrLit(Cow<'a, str>),
    Placeholder(usize),
    Column(Ident<'a>),
    SysVar {
        scope: Option<SysVarScope>,
        name: &'a str,
    },
    UnaryPos(Box<Expr<'a>>),
    UnaryNeg(Box<Expr<'a>>),
    Binary {
        op: BinaryOp,
        left: Box<Expr<'a>>,
        right: Box<Expr<'a>>,
    },
}
