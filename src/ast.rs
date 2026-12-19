use std::borrow::Cow;

use crate::catalog::OnDeleteAction;
use crate::collation::Collation;
use crate::error::{Span, SqlError};
use crate::types::{ColumnType, Value};

/// Identifier carrying its decoded name, whether it was backtick-quoted, and source span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident<'a> {
    pub name: Cow<'a, str>,
    pub quoted: bool,
    pub span: Span,
}

/// Optionally database-qualified table identifier (`[db.]table`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedTable<'a> {
    pub schema: Option<Ident<'a>>,
    pub table: Ident<'a>,
}

impl<'a> QualifiedTable<'a> {
    pub fn unqualified(table: Ident<'a>) -> Self {
        Self {
            schema: None,
            table,
        }
    }

    pub fn schema_name(&self) -> Option<&str> {
        self.schema.as_ref().map(|s| s.name.as_ref())
    }

    pub fn table_name(&self) -> &str {
        self.table.name.as_ref()
    }

    pub fn span(&self) -> Span {
        match &self.schema {
            Some(s) => Span::new(
                s.span.start,
                self.table.span.end,
                s.span.line,
                s.span.column,
            ),
            None => self.table.span,
        }
    }
}

/// Output format for `EXPLAIN [ANALYZE] [FORMAT = TRADITIONAL | TREE | JSON] <query>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExplainFormat {
    #[default]
    Traditional,
    Tree,
    Json,
}

/// Modifiers parsed on an `EXPLAIN` statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExplainOptions {
    pub analyze: bool,
    pub format: ExplainFormat,
}

/// Parsed SQL statement (Stage 1–5 DML/DDL, startup/session, transactions, indexes, EXPLAIN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement<'a> {
    Select(Box<SelectStmt<'a>>),
    Union(Box<SetOpQuery<'a>>),
    Explain {
        options: ExplainOptions,
        body: Box<QueryBody<'a>>,
    },
    CreateDatabase {
        if_not_exists: bool,
        name: Ident<'a>,
        collation: Option<Collation>,
    },
    AlterDatabase {
        name: Option<Ident<'a>>,
        collation: Collation,
    },
    DropDatabase {
        if_exists: bool,
        name: Ident<'a>,
    },
    CreateTable(Box<CreateTableStmt<'a>>),
    DropTable {
        if_exists: bool,
        tables: Vec<QualifiedTable<'a>>,
    },
    TruncateTable {
        table: QualifiedTable<'a>,
    },
    AlterTable(Box<AlterTableStmt<'a>>),
    RenameTables(Vec<(QualifiedTable<'a>, QualifiedTable<'a>)>),
    CreateView(Box<CreateViewStmt<'a>>),
    DropView {
        if_exists: bool,
        views: Vec<QualifiedTable<'a>>,
    },
    CreateIndex(CreateIndexStmt<'a>),
    DropIndex(DropIndexStmt<'a>),
    Insert(Box<InsertStmt<'a>>),
    Update(Box<UpdateStmt<'a>>),
    MultiUpdate(Box<MultiUpdateStmt<'a>>),
    Delete(Box<DeleteStmt<'a>>),
    MultiDelete(Box<MultiDeleteStmt<'a>>),
    Set(SetStmt<'a>),
    ShowWarnings,
    ShowCreateTable(QualifiedTable<'a>),
    ShowCreateView(QualifiedTable<'a>),
    ShowCreateDatabase(Ident<'a>),
    ShowCollation {
        like: Option<Cow<'a, str>>,
    },
    ShowCharset {
        like: Option<Cow<'a, str>>,
    },
    DescribeTable {
        table: QualifiedTable<'a>,
        full: bool,
        like: Option<Cow<'a, str>>,
    },
    ShowIndexes {
        table: QualifiedTable<'a>,
    },
    ShowDatabases {
        like: Option<Cow<'a, str>>,
    },
    ShowVariables {
        global: bool,
        like: Option<String>,
    },
    // Block O: `SHOW [GLOBAL|SESSION|LOCAL] STATUS [LIKE 'pattern']`.
    ShowStatus {
        global: bool,
        like: Option<String>,
    },
    ShowTableStatus {
        database: Option<Ident<'a>>,
        like: Option<String>,
    },
    Use(Ident<'a>),
    Begin,
    BeginConsistentSnapshot,
    Commit,
    Rollback,
    Savepoint(Ident<'a>),
    RollbackToSavepoint(Ident<'a>),
    ReleaseSavepoint(Ident<'a>),
    LockTables(Vec<TableLockItem<'a>>),
    UnlockTables,
    EmptyComment,
    // Stage 7: accounts, grants, metadata, and query cancellation.
    CreateUser {
        if_not_exists: bool,
        user: UserSpec<'a>,
        password: Cow<'a, str>,
        password_span: Span,
    },
    AlterUser {
        if_exists: bool,
        user: UserSpec<'a>,
        password: Cow<'a, str>,
        password_span: Span,
    },
    DropUser {
        if_exists: bool,
        user: UserSpec<'a>,
    },
    Grant {
        privileges: Vec<PrivilegeKind>,
        target: GrantTarget<'a>,
        user: UserSpec<'a>,
        with_grant_option: bool,
    },
    Revoke {
        privileges: Vec<PrivilegeKind>,
        target: GrantTarget<'a>,
        user: UserSpec<'a>,
    },
    ShowGrants {
        for_user: Option<UserSpec<'a>>,
    },
    ShowTables {
        full: bool,
        database: Option<Ident<'a>>,
        like: Option<Cow<'a, str>>,
    },
    ShowProcesslist {
        full: bool,
    },
    KillQuery {
        connection_id: Box<Expr<'a>>,
        span: Span,
    },
    KillConnection {
        connection_id: Box<Expr<'a>>,
        span: Span,
    },
    // Block R2: `BACKUP DATABASE TO '<dir>'`.
    BackupDatabase {
        output_dir: String,
    },
    // Block N1: `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE ...`.
    LoadData(Box<LoadDataStmt<'a>>),
    // Block N1: `RESET PERSIST [IF EXISTS] [var_name]`.
    ResetPersist {
        var_name: Option<Cow<'a, str>>,
        if_exists: bool,
        span: Span,
    },
}

// Stage 7: account specifier `'user'[@'host']`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSpec<'a> {
    pub username: Cow<'a, str>,
    pub host: Option<Cow<'a, str>>,
    pub span: Span,
}

// Stage 7: privilege target (`*.*`, `db.*`, `db.table`, or `table`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTarget<'a> {
    pub database: Option<Cow<'a, str>>,
    pub table: Option<Cow<'a, str>>,
    pub span: Span,
}

// Stage 7: parsed privilege keyword in `GRANT` / `REVOKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeKind {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Alter,
    Drop,
    Index,
    GrantOption,
    Usage,
    Super,
    All,
}

/// Optional scope qualifier for a system variable reference (`@@SESSION.x` / `@@GLOBAL.x`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysVarScope {
    Session,
    Global,
}

/// One table lock specification in `LOCK TABLES tbl [AS alias] (READ [LOCAL] | [LOW_PRIORITY] WRITE)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLockItem<'a> {
    pub table: QualifiedTable<'a>,
    pub alias: Option<Ident<'a>>,
    pub write: bool,
}

/// Scope qualifier for a `SET` system variable assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetScope {
    Session,
    Global,
    Persist,
    PersistOnly,
}

/// Target of a single `SET` variable assignment (`@user_var` or `[SESSION|GLOBAL|PERSIST|PERSIST_ONLY] sysvar`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetAssignmentTarget<'a> {
    UserVar(Cow<'a, str>),
    SysVar { name: Cow<'a, str>, scope: SetScope },
}

/// Duplicate-key policy on `LOAD DATA [LOCAL] INFILE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadDataDuplicateMode {
    Default,
    Ignore,
    Replace,
}

/// Target binding inside `LOAD DATA ... (col_or_user_var, ...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadDataTarget<'a> {
    Column(Ident<'a>),
    UserVar(Cow<'a, str>, Span),
}

/// Parsed `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadDataStmt<'a> {
    pub local: bool,
    pub file_name: String,
    pub file_name_span: Span,
    pub duplicate_mode: LoadDataDuplicateMode,
    pub table: QualifiedTable<'a>,
    pub charset: Option<Cow<'a, str>>,
    pub fields_terminated_by: String,
    pub fields_enclosed_by: String,
    pub fields_optionally_enclosed: bool,
    pub fields_escaped_by: String,
    pub lines_starting_by: String,
    pub lines_terminated_by: String,
    pub ignore_lines: u64,
    pub targets: Vec<LoadDataTarget<'a>>,
    pub set_assignments: Vec<Assignment<'a>>,
}

/// Value of a single `SET` variable assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetAssignmentValue<'a> {
    Expr(Expr<'a>),
    Ident(Cow<'a, str>),
    Default,
}

/// One assignment item inside `SET ... [, ...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAssignment<'a> {
    pub target: SetAssignmentTarget<'a>,
    pub value: SetAssignmentValue<'a>,
    pub span: Span,
}

/// Supported `SET` statements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetStmt<'a> {
    Names {
        charset: Cow<'a, str>,
        collation: Option<Cow<'a, str>>,
        span: Span,
    },
    TransactionIsolation {
        level: String,
        span: Span,
    },
    Assignments(Vec<SetAssignment<'a>>),
}

/// One item in a `SELECT` projection list (`*`, `alias.*`, `db.table.*`, or `expr [AS alias]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectProjectionItem<'a> {
    Wildcard {
        schema: Option<Ident<'a>>,
        table: Option<Ident<'a>>,
        span: Span,
    },
    Expr {
        expr: Expr<'a>,
        alias: Option<Ident<'a>>,
        raw_text: &'a str,
    },
}

/// Source of a `FROM` or `JOIN` table reference: either a named table (optionally schema-qualified)
/// or a derived subquery table `(SELECT ...) AS alias`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableSource<'a> {
    Named {
        schema: Option<Ident<'a>>,
        name: Ident<'a>,
    },
    Derived(Box<QueryBody<'a>>),
}

/// Table reference with optional alias in `FROM` or `JOIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRef<'a> {
    pub source: TableSource<'a>,
    pub alias: Option<Ident<'a>>,
    pub lateral: bool,
    pub span: Span,
}

impl<'a> TableRef<'a> {
    pub fn table_name_ident(&self) -> Option<&Ident<'a>> {
        match &self.source {
            TableSource::Named { name, .. } => Some(name),
            TableSource::Derived(_) => None,
        }
    }

    pub fn schema_name(&self) -> Option<&str> {
        match &self.source {
            TableSource::Named { schema, .. } => schema.as_ref().map(|s| s.name.as_ref()),
            TableSource::Derived(_) => None,
        }
    }
}

/// One Common Table Expression (`name [(col1, col2, ...)] AS (query)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CteDef<'a> {
    pub name: Ident<'a>,
    pub columns: Vec<Ident<'a>>,
    pub query: Box<QueryBody<'a>>,
    pub recursive: bool,
    pub span: Span,
}

/// One right-hand branch of a `UNION` / `UNION ALL` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnionBranch<'a> {
    pub all: bool,
    pub select: SelectStmt<'a>,
    pub span: Span,
}

/// Compound `SELECT ... UNION [ALL|DISTINCT] SELECT ... [ORDER BY ...] [LIMIT ...]` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOpQuery<'a> {
    pub ctes: Vec<CteDef<'a>>,
    pub first: SelectStmt<'a>,
    pub branches: Vec<UnionBranch<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitClause>,
}

/// Query body accepted by `EXPLAIN`, subqueries, and derived tables (`SELECT` or `UNION`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryBody<'a> {
    Select(Box<SelectStmt<'a>>),
    Union(Box<SetOpQuery<'a>>),
}

/// Target type of `CAST(expr AS type)` / `CONVERT(expr, type)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CastType {
    Signed,
    Unsigned,
    Decimal { precision: u8, scale: u8 },
    Char(Option<u32>),
    Binary(Option<u32>),
    Double,
    Date,
    DateTime,
    Time(u8),
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    Inner,
    Left,
    Right,
    Cross,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinClause<'a> {
    pub join_type: JoinType,
    pub table: TableRef<'a>,
    pub on: Option<Expr<'a>>,
    pub is_comma: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderByItem<'a> {
    pub expr: Expr<'a>,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitParam {
    Lit(usize),
    Placeholder(usize, Span),
}

impl LimitParam {
    pub const fn is_placeholder(self) -> bool {
        matches!(self, Self::Placeholder(_, _))
    }

    pub const fn try_static(self) -> Option<usize> {
        match self {
            Self::Lit(n) => Some(n),
            Self::Placeholder(_, _) => None,
        }
    }

    pub fn check_bound(self, num_params: usize) -> Result<(), SqlError> {
        if let Self::Placeholder(idx, span) = self
            && idx >= num_params
        {
            return Err(SqlError::unbound_placeholder(Some(span)));
        }
        Ok(())
    }

    pub fn resolve(self, params: &[Value]) -> Result<usize, SqlError> {
        match self {
            Self::Lit(n) => Ok(n),
            Self::Placeholder(idx, span) => {
                let val = params
                    .get(idx)
                    .ok_or_else(|| SqlError::unbound_placeholder(Some(span)))?;
                match val {
                    Value::TinyInt(n) => {
                        usize::try_from(*n).map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                    }
                    Value::Int(n) => {
                        usize::try_from(*n).map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                    }
                    Value::BigInt(n) => {
                        usize::try_from(*n).map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                    }
                    Value::Decimal(d) if d.scale() == 0 && d.unscaled() >= 0 => {
                        usize::try_from(d.unscaled())
                            .map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                    }
                    Value::Float(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => {
                        // 2^53 is the exact-integer boundary of IEEE-754 f64; also ensure exact u64->f64 round-trip & fits usize.
                        if *f > 9_007_199_254_740_992.0 {
                            return Err(SqlError::invalid_limit_arg(Some(span)));
                        }
                        let u = *f as u64;
                        if (u as f64) != *f {
                            return Err(SqlError::invalid_limit_arg(Some(span)));
                        }
                        usize::try_from(u).map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                    }
                    Value::Text(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                            trimmed
                                .parse::<usize>()
                                .map_err(|_| SqlError::invalid_limit_arg(Some(span)))
                        } else {
                            Err(SqlError::invalid_limit_arg(Some(span)))
                        }
                    }
                    _ => Err(SqlError::invalid_limit_arg(Some(span))),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitClause {
    pub count: LimitParam,
    pub offset: LimitParam,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedLimit {
    pub count: usize,
    pub offset: usize,
}

impl LimitClause {
    pub const fn try_static(self) -> Option<ResolvedLimit> {
        match (self.count.try_static(), self.offset.try_static()) {
            (Some(count), Some(offset)) => Some(ResolvedLimit { count, offset }),
            _ => None,
        }
    }

    pub fn check_bound(self, num_params: usize) -> Result<(), SqlError> {
        self.count.check_bound(num_params)?;
        self.offset.check_bound(num_params)?;
        Ok(())
    }

    pub fn resolve(self, params: &[Value]) -> Result<ResolvedLimit, SqlError> {
        self.check_bound(params.len())?;
        Ok(ResolvedLimit {
            count: self.count.resolve(params)?,
            offset: self.offset.resolve(params)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectLockMode {
    Update,
    Share,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectLockWait {
    Wait,
    NoWait,
    SkipLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectLockClause {
    pub mode: SelectLockMode,
    pub wait: SelectLockWait,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectStmt<'a> {
    pub ctes: Vec<CteDef<'a>>,
    pub distinct: bool,
    pub projection: Vec<SelectProjectionItem<'a>>,
    pub from: Option<TableRef<'a>>,
    pub joins: Vec<JoinClause<'a>>,
    pub where_clause: Option<Expr<'a>>,
    pub group_by: Vec<Expr<'a>>,
    pub having: Option<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitClause>,
    pub lock: Option<SelectLockClause>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateViewStmt<'a> {
    pub or_replace: bool,
    pub name: QualifiedTable<'a>,
    pub columns: Vec<Ident<'a>>,
    pub query: QueryBody<'a>,
    pub definition_sql: &'a str,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckConstraintAst<'a> {
    pub name: Option<Ident<'a>>,
    pub expr_sql: &'a str,
    pub expr: Expr<'a>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineForeignKeyAst<'a> {
    pub ref_table: QualifiedTable<'a>,
    pub ref_column: Ident<'a>,
    pub on_delete: OnDeleteAction,
    pub on_update: OnDeleteAction,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyAst<'a> {
    pub name: Option<Ident<'a>>,
    pub columns: Vec<Ident<'a>>,
    pub ref_table: QualifiedTable<'a>,
    pub ref_columns: Vec<Ident<'a>>,
    pub on_delete: OnDeleteAction,
    pub on_update: OnDeleteAction,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDefAst<'a> {
    pub name: Ident<'a>,
    pub col_type: ColumnType,
    pub temporal_fsp: u8,
    pub not_null: bool,
    pub explicit_null: bool,
    pub primary_key: bool,
    pub unique: bool,
    pub auto_increment: bool,
    pub default_current_timestamp: bool,
    pub default_current_timestamp_fsp: u8,
    pub default_value: Option<Expr<'a>>,
    pub references: Option<InlineForeignKeyAst<'a>>,
    pub checks: Vec<CheckConstraintAst<'a>>,
    pub collation: Option<Collation>,
    pub zerofill: bool,
    pub display_width: Option<u8>,
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableIndexAst<'a> {
    pub name: Option<Ident<'a>>,
    pub columns: Vec<Ident<'a>>,
    pub unique: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTableStmt<'a> {
    pub if_not_exists: bool,
    pub table: QualifiedTable<'a>,
    pub columns: Vec<ColumnDefAst<'a>>,
    pub table_pk: Vec<Ident<'a>>,
    pub table_indexes: Vec<TableIndexAst<'a>>,
    pub foreign_keys: Vec<ForeignKeyAst<'a>>,
    pub check_constraints: Vec<CheckConstraintAst<'a>>,
    pub auto_increment_start: Option<u64>,
    pub default_collation: Option<Collation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlterTableStmt<'a> {
    pub table: QualifiedTable<'a>,
    pub actions: Vec<AlterTableAction<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterTableAction<'a> {
    AddColumn(ColumnDefAst<'a>),
    DropColumn(Ident<'a>),
    ModifyColumn(ColumnDefAst<'a>),
    ChangeColumn {
        old_name: Ident<'a>,
        new_col: ColumnDefAst<'a>,
    },
    RenameColumn {
        old_name: Ident<'a>,
        new_name: Ident<'a>,
    },
    DropPrimaryKey(Span),
    RenameTable(QualifiedTable<'a>),
    AddIndex {
        name: Option<Ident<'a>>,
        columns: Vec<Ident<'a>>,
        unique: bool,
        span: Span,
    },
    DropIndex(Ident<'a>),
    AddForeignKey(ForeignKeyAst<'a>),
    DropForeignKey(Ident<'a>),
    AddCheck(CheckConstraintAst<'a>),
    DropCheck {
        name: Ident<'a>,
        is_generic_constraint: bool,
    },
    DisableKeys,
    EnableKeys,
    SetDefaultCollation(Collation),
    ConvertToCharset {
        collation: Collation,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateIndexStmt<'a> {
    pub name: Ident<'a>,
    pub table: QualifiedTable<'a>,
    pub columns: Vec<Ident<'a>>,
    pub unique: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropIndexStmt<'a> {
    pub name: Ident<'a>,
    pub table: QualifiedTable<'a>,
}

/// Source of rows for an `INSERT INTO` statement: `VALUES (...)` or a query (`SELECT`/`UNION`/`WITH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertSource<'a> {
    Values(Vec<Vec<Expr<'a>>>),
    Query(Box<QueryBody<'a>>),
}

/// Conflict-handling mode for `INSERT` / `INSERT IGNORE` / `REPLACE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertMode {
    Normal,
    Ignore,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertStmt<'a> {
    pub mode: InsertMode,
    pub table: QualifiedTable<'a>,
    pub columns: Vec<Ident<'a>>,
    pub source: InsertSource<'a>,
    pub row_alias: Option<Ident<'a>>,
    pub on_duplicate: Vec<Assignment<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment<'a> {
    pub table: Option<Ident<'a>>,
    pub column: Ident<'a>,
    pub value: Expr<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateStmt<'a> {
    pub table: QualifiedTable<'a>,
    pub alias: Option<Ident<'a>>,
    pub assignments: Vec<Assignment<'a>>,
    pub where_clause: Option<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiUpdateStmt<'a> {
    pub from: TableRef<'a>,
    pub joins: Vec<JoinClause<'a>>,
    pub assignments: Vec<Assignment<'a>>,
    pub where_clause: Option<Expr<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteStmt<'a> {
    pub table: QualifiedTable<'a>,
    pub where_clause: Option<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiDeleteTarget<'a> {
    pub schema: Option<Ident<'a>>,
    pub name: Ident<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiDeleteStmt<'a> {
    pub targets: Vec<MultiDeleteTarget<'a>>,
    pub from: TableRef<'a>,
    pub joins: Vec<JoinClause<'a>>,
    pub where_clause: Option<Expr<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    NullSafeEq,
    Neq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggFunc {
    CountStar,
    Count,
    Sum,
    Min,
    Max,
    Avg,
    JsonArrayAgg,
    JsonObjectAgg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFunc {
    RowNumber,
    Rank,
    DenseRank,
    Lag,
    Lead,
    FirstValue,
    LastValue,
    CountStar,
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameUnit {
    Rows,
    Range,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(usize),
    CurrentRow,
    Following(usize),
    UnboundedFollowing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowFrame {
    pub unit: WindowFrameUnit,
    pub start: WindowFrameBound,
    pub end: WindowFrameBound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSpec<'a> {
    pub partition_by: Vec<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub frame: Option<WindowFrame>,
}

/// Temporal interval unit for `DATE_ADD`, `DATE_SUB`, and `expr +/- INTERVAL n unit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntervalUnit {
    Microsecond,
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr<'a> {
    pub kind: ExprKind<'a>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind<'a> {
    NullLit,
    BoolLit(bool),
    IntLit(i128),
    DecLit(&'a str),
    StrLit(Cow<'a, str>),
    HexLit(Box<[u8]>),
    BitLit(u64, u8),
    Placeholder(usize),
    Column {
        schema: Option<Box<Ident<'a>>>,
        table: Option<Ident<'a>>,
        column: Ident<'a>,
    },
    SysVar {
        scope: Option<SysVarScope>,
        name: &'a str,
    },
    UnaryPos(Box<Expr<'a>>),
    UnaryNeg(Box<Expr<'a>>),
    UnaryBinary(Box<Expr<'a>>),
    Not(Box<Expr<'a>>),
    Binary {
        op: BinaryOp,
        left: Box<Expr<'a>>,
        right: Box<Expr<'a>>,
    },
    IsNull {
        expr: Box<Expr<'a>>,
        negated: bool,
    },
    Between {
        expr: Box<Expr<'a>>,
        low: Box<Expr<'a>>,
        high: Box<Expr<'a>>,
        negated: bool,
    },
    InList {
        expr: Box<Expr<'a>>,
        list: Vec<Expr<'a>>,
        negated: bool,
    },
    Like {
        expr: Box<Expr<'a>>,
        pattern: Box<Expr<'a>>,
        escape: Option<Box<Expr<'a>>>,
        negated: bool,
    },
    Regexp {
        expr: Box<Expr<'a>>,
        pattern: Box<Expr<'a>>,
        negated: bool,
    },
    UserVar(Cow<'a, str>),
    AssignUserVar {
        name: Cow<'a, str>,
        value: Box<Expr<'a>>,
    },
    Case {
        operand: Option<Box<Expr<'a>>>,
        when_clauses: Vec<(Expr<'a>, Expr<'a>)>,
        else_expr: Option<Box<Expr<'a>>>,
    },
    FuncCall {
        name: &'a str,
        args: Vec<Expr<'a>>,
    },
    Aggregate {
        func: AggFunc,
        distinct: bool,
        args: Vec<Expr<'a>>,
    },
    Window {
        func: WindowFunc,
        args: Vec<Expr<'a>>,
        over: WindowSpec<'a>,
    },
    GroupConcat {
        distinct: bool,
        exprs: Vec<Expr<'a>>,
        order_by: Vec<OrderByItem<'a>>,
        separator: Option<Cow<'a, str>>,
    },
    DateAddSub {
        base: Box<Expr<'a>>,
        amount: Box<Expr<'a>>,
        unit: IntervalUnit,
        add: bool,
    },
    Cast {
        expr: Box<Expr<'a>>,
        target: CastType,
    },
    Collate {
        expr: Box<Expr<'a>>,
        collation: Collation,
    },
    ConvertUsing {
        expr: Box<Expr<'a>>,
        charset_binary: bool,
    },
    ScalarSubquery(Box<QueryBody<'a>>),
    Exists {
        query: Box<QueryBody<'a>>,
        negated: bool,
    },
    InSubquery {
        expr: Box<Expr<'a>>,
        query: Box<QueryBody<'a>>,
        negated: bool,
    },
    // Stage 7:
    CurrentUser,
    ConnectionId,
    // Block T: SQL `DEFAULT` keyword in INSERT VALUES / UPDATE SET / ON DUPLICATE KEY UPDATE.
    DefaultVal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_param_accepts_exact_non_negative_floats_and_rejects_invalid() {
        let span = Span::new(0, 1, 1, 1);
        let p = LimitParam::Placeholder(0, span);

        assert_eq!(p.resolve(&[Value::Float(0.0)]).unwrap(), 0);
        assert_eq!(p.resolve(&[Value::Float(-0.0)]).unwrap(), 0);
        assert_eq!(p.resolve(&[Value::Float(42.0)]).unwrap(), 42);
        assert_eq!(
            p.resolve(&[Value::Float(9_007_199_254_740_992.0)]).unwrap(),
            9_007_199_254_740_992
        );

        for bad in [
            Value::Float(-1.0),
            Value::Float(1.5),
            Value::Float(f64::NAN),
            Value::Float(f64::INFINITY),
            Value::Float(f64::NEG_INFINITY),
            Value::Float(9_007_199_254_740_994.0),
            Value::Float(1e20),
        ] {
            assert_eq!(p.resolve(&[bad]).unwrap_err().errno, 1210);
        }
    }
}
