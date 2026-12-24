use std::borrow::Cow;

use crate::catalog::{GeneratedStorage, IndexExtra, IndexKind, OnDeleteAction};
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
    /// The body is how this data change finds its rows.
    pub dml: Option<ExplainDml>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplainDml {
    Insert,
    Replace,
    Update,
    Delete,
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
        /// `None` keeps the collation.
        collation: Option<Collation>,
    },
    DropDatabase {
        if_exists: bool,
        name: Ident<'a>,
    },
    CreateTable(Box<CreateTableStmt<'a>>),
    DropTable {
        if_exists: bool,
        /// `DROP TEMPORARY TABLE`: only tables of the session.
        temporary: bool,
        tables: Vec<QualifiedTable<'a>>,
    },
    TruncateTable {
        table: QualifiedTable<'a>,
    },
    AlterTable(Box<AlterTableStmt<'a>>),
    RenameTables(Vec<(QualifiedTable<'a>, QualifiedTable<'a>)>),
    /// `CHECK`, `OPTIMIZE`, `REPAIR` or `CHECKSUM TABLE`.
    TableMaintenance {
        op: TableOp,
        tables: Vec<QualifiedTable<'a>>,
    },
    CreateView(Box<CreateViewStmt<'a>>),
    DropView {
        if_exists: bool,
        views: Vec<QualifiedTable<'a>>,
    },
    CreateTrigger(Box<CreateTriggerStmt<'a>>),
    DropTrigger {
        if_exists: bool,
        name: QualifiedTable<'a>,
    },
    CreateIndex(Box<CreateIndexStmt<'a>>),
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
    ShowCreateTrigger(QualifiedTable<'a>),
    ShowTriggers {
        database: Option<Ident<'a>>,
        like: Option<Cow<'a, str>>,
        where_clause: Option<Box<Expr<'a>>>,
    },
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
    /// `START TRANSACTION READ ONLY | READ WRITE [, WITH CONSISTENT SNAPSHOT]`.
    StartTransaction {
        read_only: bool,
        snapshot: bool,
    },
    /// `COMMIT` or `ROLLBACK` with `AND [NO] CHAIN` or `[NO] RELEASE`.
    EndTransaction {
        commit: bool,
        chain: Option<bool>,
        release: Option<bool>,
    },
    /// A `SHOW` of something that has no storage of its own.
    ShowExtra {
        kind: ShowKind,
        like: Option<String>,
    },
    /// `SHOW ... WHERE condition`.
    ShowWhere {
        show: Box<Statement<'a>>,
        filter: Box<Expr<'a>>,
    },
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
        require_tls: RequireTls,
    },
    AlterUser {
        if_exists: bool,
        user: UserSpec<'a>,
        password: Option<Cow<'a, str>>,
        password_span: Option<Span>,
        require_tls: Option<RequireTls>,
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
    // Block Q2: `ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE t1 [, t2 ...]`.
    AnalyzeTable {
        tables: Vec<QualifiedTable<'a>>,
        local: bool,
    },
    // Block R3: Async WAL-streaming replication contextual SQL commands.
    ShowReplicaStatus,
    ShowReplicas,
    StartReplica,
    StopReplica,
    PromoteReplica,
    Shutdown,
    Prepare {
        name: Ident<'a>,
        source: PrepareSource<'a>,
    },
    Execute {
        name: Ident<'a>,
        /// The user variables of `USING`.
        using: Vec<Cow<'a, str>>,
    },
    Deallocate {
        name: Ident<'a>,
    },
    Do(Vec<Expr<'a>>),
    /// `CALL`, or `DROP PROCEDURE | FUNCTION | EVENT`: no routine exists.
    MissingRoutine {
        kind: &'static str,
        name: QualifiedTable<'a>,
        if_exists: bool,
    },
}

/// The text of `PREPARE ... FROM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareSource<'a> {
    Text(Cow<'a, str>),
    Variable(Cow<'a, str>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexHintKind {
    Use,
    Ignore,
    Force,
}

/// The `FOR` part of an index hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexHintScope {
    All,
    Join,
    OrderBy,
    GroupBy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexHint<'a> {
    pub kind: IndexHintKind,
    pub scope: IndexHintScope,
    pub names: Vec<Ident<'a>>,
}

/// `INTO OUTFILE` / `INTO DUMPFILE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntoFile<'a> {
    pub dump: bool,
    pub path: Cow<'a, str>,
    pub fields_terminated_by: String,
    pub fields_enclosed_by: String,
    pub fields_optionally_enclosed: bool,
    pub fields_escaped_by: String,
    pub lines_starting_by: String,
    pub lines_terminated_by: String,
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

// Block N2: per-account TLS / mTLS client certificate requirement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RequireTls {
    #[default]
    None,
    Ssl,
    X509 {
        issuer: Option<String>,
        subject: Option<String>,
    },
}

// Stage 7: parsed privilege keyword in `GRANT` / `REVOKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeKind {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    CreateTemporaryTables,
    Alter,
    Drop,
    Index,
    GrantOption,
    Usage,
    Super,
    Shutdown,
    Trigger,
    ReplicationSlave,
    ReplicationClient,
    All,
}

/// What a [`Statement::ShowExtra`] lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowKind {
    Engines,
    Plugins,
    Privileges,
    Events,
    FunctionStatus,
    ProcedureStatus,
    BinaryLogStatus,
    BinaryLogs,
    OpenTables,
    Errors,
    CountWarnings,
    CountErrors,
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
        /// Written as `SET CHARACTER SET`, which keeps the database's collation.
        character_set: bool,
    },
    /// `SET [GLOBAL | SESSION] TRANSACTION`. Without a scope it is for the next transaction only.
    Transaction {
        scope: Option<SetScope>,
        isolation: Option<String>,
        read_only: Option<bool>,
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
        raw_text: Cow<'a, str>,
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
    pub index_hints: Vec<IndexHint<'a>>,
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

/// Set operator kind connecting branches of a compound query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOpKind {
    Union,
    Intersect,
    Except,
}

/// One right-hand branch of a `UNION` / `INTERSECT` / `EXCEPT` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOpBranch<'a> {
    pub op: SetOpKind,
    pub all: bool,
    pub body: QueryBody<'a>,
    pub span: Span,
}

/// Compound `SELECT ... (UNION | INTERSECT | EXCEPT) [ALL|DISTINCT] SELECT ... [ORDER BY ...] [LIMIT ...]` query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOpQuery<'a> {
    pub ctes: Vec<CteDef<'a>>,
    pub first: Box<QueryBody<'a>>,
    pub branches: Vec<SetOpBranch<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitClause>,
    /// Whether this is an operand of another set operation, which then decides the collations.
    pub nested: bool,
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
    DateTime(u8),
    Time(u8),
    Json,
    Year,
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
    pub natural: bool,
    pub using_cols: Vec<Ident<'a>>,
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
    /// `GROUP BY ... WITH ROLLUP`.
    pub rollup: bool,
    /// The user variables of `INTO @a, @b`.
    pub into: Vec<Cow<'a, str>>,
    /// Set for `JSON_TABLE`: the rows come from the document that is the one projection.
    pub json_table: Option<Box<JsonTable>>,
    pub outfile: Option<Box<IntoFile<'a>>>,
    /// `SQL_CALC_FOUND_ROWS`.
    pub calc_found_rows: bool,
    /// The tables of `FOR UPDATE OF`.
    pub lock_of: Vec<Ident<'a>>,
}

/// `JSON_TABLE(doc, path COLUMNS (..))` without the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonTable {
    pub path: String,
    pub columns: Vec<JsonTableColumn>,
    pub plan: crate::exec::JsonTablePlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonTableColumn {
    Ordinality(String),
    Value(String, JsonTableValue),
    Nested(String, Vec<JsonTableColumn>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonTableValue {
    pub col_type: ColumnType,
    pub fsp: u8,
    /// The members of an `ENUM` or `SET`.
    pub members: Vec<String>,
    pub path: String,
    pub exists: bool,
    pub on_empty: JsonTableOn,
    pub on_error: JsonTableOn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonTableOn {
    Null,
    Error,
    Default(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewCheckOption {
    #[default]
    None,
    Local,
    Cascaded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateViewStmt<'a> {
    pub or_replace: bool,
    pub name: QualifiedTable<'a>,
    pub columns: Vec<Ident<'a>>,
    pub query: QueryBody<'a>,
    pub definition_sql: Cow<'a, str>,
    pub check_option: ViewCheckOption,
    pub temptable: bool,
    /// `SQL SECURITY INVOKER`.
    pub invoker: bool,
    pub span: Span,
    /// `ALTER VIEW`: the view has to be there.
    pub must_exist: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTiming {
    Before,
    After,
}

impl TriggerTiming {
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Before => "BEFORE",
            Self::After => "AFTER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerEvent {
    Insert,
    Update,
    Delete,
}

impl TriggerEvent {
    pub const fn as_sql_str(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerOrder<'a> {
    Follows(Ident<'a>),
    Precedes(Ident<'a>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerDefiner<'a> {
    CurrentUser,
    User(UserSpec<'a>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerSetTarget<'a> {
    New {
        column: Ident<'a>,
        value: Expr<'a>,
        span: Span,
    },
    Old {
        column: Ident<'a>,
        span: Span,
    },
    UserVar {
        name: Cow<'a, str>,
        value: Expr<'a>,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TriggerStmt<'a> {
    Set(Vec<TriggerSetTarget<'a>>),
    If {
        branches: Vec<(Expr<'a>, Vec<TriggerStmt<'a>>)>,
        else_body: Vec<TriggerStmt<'a>>,
        span: Span,
    },
    Signal {
        sqlstate: Cow<'a, str>,
        message_text: Option<Expr<'a>>,
        mysql_errno: Option<Expr<'a>>,
        span: Span,
    },
    Dml(Box<Statement<'a>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTriggerStmt<'a> {
    pub definer: Option<TriggerDefiner<'a>>,
    pub if_not_exists: bool,
    pub name: QualifiedTable<'a>,
    pub timing: TriggerTiming,
    pub event: TriggerEvent,
    pub table: QualifiedTable<'a>,
    pub order: Option<TriggerOrder<'a>>,
    pub body: Vec<TriggerStmt<'a>>,
    pub body_sql: Cow<'a, str>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckConstraintAst<'a> {
    pub name: Option<Ident<'a>>,
    pub expr_sql: Cow<'a, str>,
    pub expr: Expr<'a>,
    pub enforced: bool,
    /// The column whose definition contains the check, which may read no other one.
    pub only_column: Option<Ident<'a>>,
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
pub struct GeneratedColAst<'a> {
    pub expr: Expr<'a>,
    pub expr_sql: Cow<'a, str>,
    pub storage: GeneratedStorage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexKeyPartAst<'a> {
    Column {
        ident: Ident<'a>,
        prefix_len: Option<u32>,
    },
    Expr {
        expr: Expr<'a>,
        expr_sql: Cow<'a, str>,
        span: Span,
    },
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
    /// `DEFAULT (expr)`, evaluated for each row.
    pub default_expr: Option<Box<DefaultExprAst<'a>>>,
    /// The precision of `ON UPDATE CURRENT_TIMESTAMP`.
    pub on_update_now: Option<u8>,
    pub invisible: bool,
    pub comment: String,
    pub references: Option<InlineForeignKeyAst<'a>>,
    pub checks: Vec<CheckConstraintAst<'a>>,
    pub collation: Option<Collation>,
    pub zerofill: bool,
    pub display_width: Option<u8>,
    pub enum_values: Vec<String>,
    /// `(M, D)` of `DOUBLE(M,D)` / `FLOAT(M,D)`.
    pub float_scale: Option<(u8, u8)>,
    pub legacy_collation: Option<&'static str>,
    /// `UNSIGNED` on a `DECIMAL`, `FLOAT` or `DOUBLE`.
    pub unsigned_number: bool,
    pub generated: Option<GeneratedColAst<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableIndexAst<'a> {
    pub name: Option<Ident<'a>>,
    pub key_parts: Vec<IndexKeyPartAst<'a>>,
    pub unique: bool,
    pub kind: IndexKind,
    pub span: Span,
    pub extra: IndexExtra,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateTableStmt<'a> {
    pub if_not_exists: bool,
    /// `CREATE TEMPORARY TABLE`: a table of the session.
    pub temporary: bool,
    pub table: QualifiedTable<'a>,
    pub columns: Vec<ColumnDefAst<'a>>,
    pub table_pk: Vec<Ident<'a>>,
    pub table_indexes: Vec<TableIndexAst<'a>>,
    pub foreign_keys: Vec<ForeignKeyAst<'a>>,
    pub check_constraints: Vec<CheckConstraintAst<'a>>,
    pub auto_increment_start: Option<u64>,
    pub default_collation: Option<Collation>,
    /// `CREATE TABLE t LIKE other`: everything else is empty.
    pub like: Option<QualifiedTable<'a>>,
    pub primary_extra: IndexExtra,
    pub comment: String,
    pub legacy_collation: Option<&'static str>,
    /// `[IGNORE | REPLACE] [AS] query`.
    pub source: Option<Box<CreateSource<'a>>>,
    /// Warnings about the statement's text.
    pub warnings: Vec<(u16, &'static str)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSource<'a> {
    pub mode: InsertMode,
    pub query: QueryBody<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableOp {
    Check,
    Optimize,
    Repair,
    Checksum,
}

impl TableOp {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Optimize => "optimize",
            Self::Repair => "repair",
            Self::Checksum => "checksum",
        }
    }
}

/// A table-wide clause of `ALTER TABLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterOption<'a> {
    AutoIncrement(u64),
    Comment(String),
    /// `FORCE`, or a table option that only affects MySQL's storage.
    Rebuild,
    Storage,
    OrderBy(Vec<(Ident<'a>, bool)>),
    Algorithm(AlterAlgorithm),
    Lock(AlterLock),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlterAlgorithm {
    Default,
    Instant,
    Inplace,
    Copy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlterLock {
    Default,
    None,
    Shared,
    Exclusive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlterTableStmt<'a> {
    pub table: QualifiedTable<'a>,
    pub actions: Vec<AlterTableAction<'a>>,
    pub warnings: Vec<(u16, &'static str)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterTableAction<'a> {
    /// The `FIRST`/`AFTER column` of an added or changed column.
    MoveColumn {
        name: Ident<'a>,
        after: Option<Ident<'a>>,
    },
    AlterColumnDefault {
        name: Ident<'a>,
        /// A literal; neither for `DROP DEFAULT`.
        default: Option<Expr<'a>>,
        default_expr: Option<Box<DefaultExprAst<'a>>>,
    },
    /// Checks what the `DEFAULT (expr)` of the columns read, after the other actions.
    CheckDefaults,
    SetColumnVisibility {
        name: Ident<'a>,
        visible: bool,
    },
    AddPrimaryKey {
        columns: Vec<Ident<'a>>,
        span: Span,
        extra: IndexExtra,
    },
    Option(AlterOption<'a>),
    /// Internal: turns on `AUTO_INCREMENT` of an added column and numbers the existing rows.
    NumberRows(Ident<'a>),
    RenameIndex {
        old: Ident<'a>,
        new: Ident<'a>,
    },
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
        key_parts: Vec<IndexKeyPartAst<'a>>,
        unique: bool,
        kind: IndexKind,
        span: Span,
        extra: IndexExtra,
    },
    DropIndex(Ident<'a>),
    AddForeignKey(ForeignKeyAst<'a>),
    DropForeignKey(Ident<'a>),
    AddCheck(CheckConstraintAst<'a>),
    DropCheck {
        name: Ident<'a>,
        is_generic_constraint: bool,
    },
    /// `ALTER {CHECK | CONSTRAINT} name [NOT] ENFORCED`
    AlterCheck {
        name: Ident<'a>,
        is_generic_constraint: bool,
        enforced: bool,
    },
    DisableKeys,
    EnableKeys,
    SetDefaultCollation(Collation, Option<&'static str>),
    ConvertToCharset {
        collation: Collation,
        legacy: Option<&'static str>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateIndexStmt<'a> {
    pub name: Ident<'a>,
    pub table: QualifiedTable<'a>,
    pub key_parts: Vec<IndexKeyPartAst<'a>>,
    pub unique: bool,
    pub extra: IndexExtra,
    pub algorithm: AlterAlgorithm,
    pub lock: AlterLock,
    pub kind: IndexKind,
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
    /// The column names of `AS v(x, y)`.
    pub row_columns: Vec<Ident<'a>>,
    /// `INSERT DELAYED`, which MySQL runs as a plain `INSERT` with a warning.
    pub delayed: bool,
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
    pub ignore: bool,
    pub table: QualifiedTable<'a>,
    pub alias: Option<Ident<'a>>,
    pub assignments: Vec<Assignment<'a>>,
    pub where_clause: Option<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub limit: Option<LimitParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiUpdateStmt<'a> {
    pub ignore: bool,
    pub from: TableRef<'a>,
    pub joins: Vec<JoinClause<'a>>,
    pub assignments: Vec<Assignment<'a>>,
    pub where_clause: Option<Expr<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteStmt<'a> {
    pub ignore: bool,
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
    pub ignore: bool,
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
    Stat(StatFunc),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatFunc {
    StdPop,
    StdSamp,
    VarPop,
    VarSamp,
    BitAnd,
    BitOr,
    BitXor,
}

impl StatFunc {
    pub fn from_name(name: &str) -> Option<Self> {
        [
            ("STD", Self::StdPop),
            ("STDDEV", Self::StdPop),
            ("STDDEV_POP", Self::StdPop),
            ("STDDEV_SAMP", Self::StdSamp),
            ("VARIANCE", Self::VarPop),
            ("VAR_POP", Self::VarPop),
            ("VAR_SAMP", Self::VarSamp),
            ("BIT_AND", Self::BitAnd),
            ("BIT_OR", Self::BitOr),
            ("BIT_XOR", Self::BitXor),
        ]
        .into_iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, f)| f)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::StdPop => "std",
            Self::StdSamp => "stddev_samp",
            Self::VarPop => "variance",
            Self::VarSamp => "var_samp",
            Self::BitAnd => "bit_and",
            Self::BitOr => "bit_or",
            Self::BitXor => "bit_xor",
        }
    }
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
    PercentRank,
    CumeDist,
    Ntile,
    NthValue,
    /// An aggregate without a variant of its own.
    Agg(AggFunc),
}

impl WindowFunc {
    /// The name as MySQL's messages print it.
    pub fn name(self) -> &'static str {
        match self {
            Self::RowNumber => "row_number",
            Self::Rank => "rank",
            Self::DenseRank => "dense_rank",
            Self::Lag => "lag",
            Self::Lead => "lead",
            Self::FirstValue => "first_value",
            Self::LastValue => "last_value",
            Self::PercentRank => "percent_rank",
            Self::CumeDist => "cume_dist",
            Self::Ntile => "ntile",
            Self::NthValue => "nth_value",
            Self::CountStar | Self::Count | Self::Agg(AggFunc::CountStar | AggFunc::Count) => {
                "count"
            }
            Self::Sum | Self::Agg(AggFunc::Sum) => "sum",
            Self::Avg | Self::Agg(AggFunc::Avg) => "avg",
            Self::Min | Self::Agg(AggFunc::Min) => "min",
            Self::Max | Self::Agg(AggFunc::Max) => "max",
            Self::Agg(AggFunc::JsonArrayAgg) => "json_arrayagg",
            Self::Agg(AggFunc::JsonObjectAgg) => "json_objectagg",
            Self::Agg(AggFunc::Stat(stat)) => stat.name(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameUnit {
    Rows,
    Range,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowFrameOffset<'a> {
    Expr(Box<Expr<'a>>),
    Interval {
        amount: Box<Expr<'a>>,
        unit: IntervalUnit,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowFrameBound<'a> {
    UnboundedPreceding,
    Preceding(WindowFrameOffset<'a>),
    CurrentRow,
    Following(WindowFrameOffset<'a>),
    UnboundedFollowing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowFrame<'a> {
    pub unit: WindowFrameUnit,
    pub start: WindowFrameBound<'a>,
    pub end: WindowFrameBound<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSpec<'a> {
    /// The named window this one builds on, and whether it was written `OVER name`. Resolved by
    /// the parser, so always `None` in a parsed statement.
    pub base: Option<Box<(Ident<'a>, bool)>>,
    pub partition_by: Vec<Expr<'a>>,
    pub order_by: Vec<OrderByItem<'a>>,
    pub frame: Option<WindowFrame<'a>>,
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
    YearMonth,
    DayHour,
    DayMinute,
    DaySecond,
    DayMicrosecond,
    HourMinute,
    HourSecond,
    HourMicrosecond,
    MinuteSecond,
    MinuteMicrosecond,
    SecondMicrosecond,
}

impl IntervalUnit {
    const NAMES: [(&'static str, Self); 20] = [
        ("MICROSECOND", Self::Microsecond),
        ("SECOND", Self::Second),
        ("MINUTE", Self::Minute),
        ("HOUR", Self::Hour),
        ("DAY", Self::Day),
        ("WEEK", Self::Week),
        ("MONTH", Self::Month),
        ("QUARTER", Self::Quarter),
        ("YEAR", Self::Year),
        ("YEAR_MONTH", Self::YearMonth),
        ("DAY_HOUR", Self::DayHour),
        ("DAY_MINUTE", Self::DayMinute),
        ("DAY_SECOND", Self::DaySecond),
        ("DAY_MICROSECOND", Self::DayMicrosecond),
        ("HOUR_MINUTE", Self::HourMinute),
        ("HOUR_SECOND", Self::HourSecond),
        ("HOUR_MICROSECOND", Self::HourMicrosecond),
        ("MINUTE_SECOND", Self::MinuteSecond),
        ("MINUTE_MICROSECOND", Self::MinuteMicrosecond),
        ("SECOND_MICROSECOND", Self::SecondMicrosecond),
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Self::NAMES
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|&(_, unit)| unit)
    }

    pub fn name(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|&&(_, unit)| unit == self)
            .map_or("", |&(name, _)| name)
    }

    /// The single units a unit is made of, from the largest.
    pub fn parts(self) -> &'static [Self] {
        const ALL: [IntervalUnit; 5] = [
            IntervalUnit::Day,
            IntervalUnit::Hour,
            IntervalUnit::Minute,
            IntervalUnit::Second,
            IntervalUnit::Microsecond,
        ];
        match self {
            Self::YearMonth => &[Self::Year, Self::Month],
            Self::DayHour => &[Self::Day, Self::Hour],
            Self::DayMinute => &[Self::Day, Self::Hour, Self::Minute],
            Self::DaySecond => &[Self::Day, Self::Hour, Self::Minute, Self::Second],
            Self::DayMicrosecond => &ALL,
            Self::HourMinute => &[Self::Hour, Self::Minute],
            Self::HourSecond => &[Self::Hour, Self::Minute, Self::Second],
            Self::HourMicrosecond => &[Self::Hour, Self::Minute, Self::Second, Self::Microsecond],
            Self::MinuteSecond => &[Self::Minute, Self::Second],
            Self::MinuteMicrosecond => &[Self::Minute, Self::Second, Self::Microsecond],
            Self::SecondMicrosecond => &[Self::Second, Self::Microsecond],
            _ => &[],
        }
    }

    /// The number of values an amount of this unit has.
    pub fn fields(self) -> usize {
        self.parts().len().max(1)
    }

    fn any_part(self, test: fn(Self) -> bool) -> bool {
        match self.parts() {
            [] => test(self),
            parts => parts.iter().any(|&p| test(p)),
        }
    }

    pub fn has_date_field(self) -> bool {
        self.any_part(|u| {
            matches!(
                u,
                Self::Day | Self::Week | Self::Month | Self::Quarter | Self::Year
            )
        })
    }

    pub fn has_time_field(self) -> bool {
        self.any_part(|u| {
            matches!(
                u,
                Self::Hour | Self::Minute | Self::Second | Self::Microsecond
            )
        })
    }

    pub fn ends_in_microseconds(self) -> bool {
        self.parts().last() == Some(&Self::Microsecond)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubqueryQuantifier {
    Any,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr<'a> {
    pub kind: ExprKind<'a>,
    pub span: Span,
}

/// Search modifier for `MATCH(...) AGAINST(... <mode>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FulltextMode {
    NaturalLanguage,
    NaturalLanguageQueryExpansion,
    Boolean,
    QueryExpansion,
}

/// Qualified or unqualified column reference (`[schema.][table.]column`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnRefAst<'a> {
    pub schema: Option<Ident<'a>>,
    pub table: Option<Ident<'a>>,
    pub column: Ident<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind<'a> {
    NullLit,
    BoolLit(bool),
    IntLit(i128),
    DecLit(Cow<'a, str>),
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
        name: Cow<'a, str>,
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
        name: Cow<'a, str>,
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
    QuantifiedSubquery {
        op: BinaryOp,
        quantifier: SubqueryQuantifier,
        expr: Box<Expr<'a>>,
        query: Box<QueryBody<'a>>,
    },
    // Stage 7:
    CurrentUser,
    ConnectionId,
    // Block T: SQL `DEFAULT` keyword in INSERT VALUES / UPDATE SET / ON DUPLICATE KEY UPDATE.
    DefaultVal,
    // Block I2: `MATCH (col1, ...) AGAINST (expr [modifier])`.
    MatchAgainst {
        columns: Vec<ColumnRefAst<'a>>,
        query: Box<Expr<'a>>,
        mode: FulltextMode,
    },
    /// The value of the n-th (0-based) select item, referred to by position or alias from
    /// `GROUP BY` / `HAVING` / `ORDER BY`. The parser never produces this; the executor binds it.
    SelectRef(usize),
}

impl<'a> Expr<'a> {
    /// The position this names in `ORDER BY` / `GROUP BY`: MySQL reads a bare unsigned integer
    /// that way. `+n` counts (and so does `(n)`, which leaves no AST node); `-n`, `1+1`, `'1'`
    /// and `?` are constants.
    pub(crate) fn positional_literal(&self) -> Option<u64> {
        match &self.kind {
            ExprKind::IntLit(n) => u64::try_from(*n).ok(),
            ExprKind::UnaryPos(inner) => inner.positional_literal(),
            _ => None,
        }
    }

    /// Calls `f` on every direct child expression. Subquery bodies are a separate name scope
    /// and are not visited.
    pub(crate) fn for_each_child_mut<E>(
        &mut self,
        f: &mut impl FnMut(&mut Expr<'a>) -> Result<(), E>,
    ) -> Result<(), E> {
        match &mut self.kind {
            ExprKind::NullLit
            | ExprKind::BoolLit(_)
            | ExprKind::IntLit(_)
            | ExprKind::DecLit(_)
            | ExprKind::StrLit(_)
            | ExprKind::HexLit(_)
            | ExprKind::BitLit(_, _)
            | ExprKind::Placeholder(_)
            | ExprKind::Column { .. }
            | ExprKind::SysVar { .. }
            | ExprKind::UserVar(_)
            | ExprKind::ScalarSubquery(_)
            | ExprKind::Exists { .. }
            | ExprKind::CurrentUser
            | ExprKind::ConnectionId
            | ExprKind::DefaultVal
            | ExprKind::SelectRef(_) => Ok(()),
            ExprKind::UnaryPos(e)
            | ExprKind::UnaryNeg(e)
            | ExprKind::UnaryBinary(e)
            | ExprKind::Not(e)
            | ExprKind::IsNull { expr: e, .. }
            | ExprKind::AssignUserVar { value: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::Collate { expr: e, .. }
            | ExprKind::ConvertUsing { expr: e, .. }
            | ExprKind::InSubquery { expr: e, .. }
            | ExprKind::QuantifiedSubquery { expr: e, .. } => f(e),
            ExprKind::Binary { left, right, .. } => {
                f(left)?;
                f(right)
            }
            ExprKind::Between {
                expr, low, high, ..
            } => {
                f(expr)?;
                f(low)?;
                f(high)
            }
            ExprKind::InList { expr, list, .. } => {
                f(expr)?;
                list.iter_mut().try_for_each(f)
            }
            ExprKind::Like {
                expr,
                pattern,
                escape,
                ..
            } => {
                f(expr)?;
                f(pattern)?;
                escape.iter_mut().try_for_each(|e| f(e))
            }
            ExprKind::Regexp { expr, pattern, .. } => {
                f(expr)?;
                f(pattern)
            }
            ExprKind::Case {
                operand,
                when_clauses,
                else_expr,
            } => {
                operand.iter_mut().try_for_each(|e| f(e))?;
                for (when, then) in when_clauses {
                    f(when)?;
                    f(then)?;
                }
                else_expr.iter_mut().try_for_each(|e| f(e))
            }
            ExprKind::FuncCall { args, .. } | ExprKind::Aggregate { args, .. } => {
                args.iter_mut().try_for_each(f)
            }
            ExprKind::Window { args, over, .. } => {
                args.iter_mut().try_for_each(&mut *f)?;
                over.partition_by.iter_mut().try_for_each(&mut *f)?;
                over.order_by.iter_mut().try_for_each(|o| f(&mut o.expr))
            }
            ExprKind::GroupConcat {
                exprs, order_by, ..
            } => {
                exprs.iter_mut().try_for_each(&mut *f)?;
                order_by.iter_mut().try_for_each(|o| f(&mut o.expr))
            }
            ExprKind::DateAddSub { base, amount, .. } => {
                f(base)?;
                f(amount)
            }
            ExprKind::MatchAgainst { query, .. } => f(query),
        }
    }
}

#[inline]
fn cow_into_owned(c: Cow<'_, str>) -> Cow<'static, str> {
    Cow::Owned(c.into_owned())
}

#[inline]
fn opt_cow_into_owned(c: Option<Cow<'_, str>>) -> Option<Cow<'static, str>> {
    c.map(cow_into_owned)
}

impl Ident<'_> {
    pub fn into_owned(self) -> Ident<'static> {
        Ident {
            name: cow_into_owned(self.name),
            quoted: self.quoted,
            span: self.span,
        }
    }
}

impl QualifiedTable<'_> {
    pub fn into_owned(self) -> QualifiedTable<'static> {
        QualifiedTable {
            schema: self.schema.map(Ident::into_owned),
            table: self.table.into_owned(),
        }
    }
}

impl UserSpec<'_> {
    pub fn into_owned(self) -> UserSpec<'static> {
        UserSpec {
            username: cow_into_owned(self.username),
            host: opt_cow_into_owned(self.host),
            span: self.span,
        }
    }
}

impl GrantTarget<'_> {
    pub fn into_owned(self) -> GrantTarget<'static> {
        GrantTarget {
            database: opt_cow_into_owned(self.database),
            table: opt_cow_into_owned(self.table),
            span: self.span,
        }
    }
}

impl TableLockItem<'_> {
    pub fn into_owned(self) -> TableLockItem<'static> {
        TableLockItem {
            table: self.table.into_owned(),
            alias: self.alias.map(Ident::into_owned),
            write: self.write,
        }
    }
}

impl SetAssignmentTarget<'_> {
    pub fn into_owned(self) -> SetAssignmentTarget<'static> {
        match self {
            Self::UserVar(s) => SetAssignmentTarget::UserVar(cow_into_owned(s)),
            Self::SysVar { name, scope } => SetAssignmentTarget::SysVar {
                name: cow_into_owned(name),
                scope,
            },
        }
    }
}

impl SetAssignmentValue<'_> {
    pub fn into_owned(self) -> SetAssignmentValue<'static> {
        match self {
            Self::Expr(e) => SetAssignmentValue::Expr(e.into_owned()),
            Self::Ident(s) => SetAssignmentValue::Ident(cow_into_owned(s)),
            Self::Default => SetAssignmentValue::Default,
        }
    }
}

impl SetAssignment<'_> {
    pub fn into_owned(self) -> SetAssignment<'static> {
        SetAssignment {
            target: self.target.into_owned(),
            value: self.value.into_owned(),
            span: self.span,
        }
    }
}

impl SetStmt<'_> {
    pub fn into_owned(self) -> SetStmt<'static> {
        match self {
            Self::Names {
                charset,
                collation,
                span,
                character_set,
            } => SetStmt::Names {
                charset: cow_into_owned(charset),
                collation: opt_cow_into_owned(collation),
                span,
                character_set,
            },
            Self::Transaction {
                scope,
                isolation,
                read_only,
                span,
            } => SetStmt::Transaction {
                scope,
                isolation,
                read_only,
                span,
            },
            Self::Assignments(list) => {
                SetStmt::Assignments(list.into_iter().map(SetAssignment::into_owned).collect())
            }
        }
    }
}

impl SelectProjectionItem<'_> {
    pub fn into_owned(self) -> SelectProjectionItem<'static> {
        match self {
            Self::Wildcard {
                schema,
                table,
                span,
            } => SelectProjectionItem::Wildcard {
                schema: schema.map(Ident::into_owned),
                table: table.map(Ident::into_owned),
                span,
            },
            Self::Expr {
                expr,
                alias,
                raw_text,
            } => SelectProjectionItem::Expr {
                expr: expr.into_owned(),
                alias: alias.map(Ident::into_owned),
                raw_text: cow_into_owned(raw_text),
            },
        }
    }
}

impl TableSource<'_> {
    pub fn into_owned(self) -> TableSource<'static> {
        match self {
            Self::Named { schema, name } => TableSource::Named {
                schema: schema.map(Ident::into_owned),
                name: name.into_owned(),
            },
            Self::Derived(qb) => TableSource::Derived(Box::new(qb.into_owned())),
        }
    }
}

impl TableRef<'_> {
    pub fn into_owned(self) -> TableRef<'static> {
        TableRef {
            source: self.source.into_owned(),
            alias: self.alias.map(Ident::into_owned),
            lateral: self.lateral,
            index_hints: self
                .index_hints
                .into_iter()
                .map(|hint| IndexHint {
                    kind: hint.kind,
                    scope: hint.scope,
                    names: hint.names.into_iter().map(Ident::into_owned).collect(),
                })
                .collect(),
            span: self.span,
        }
    }
}

impl CteDef<'_> {
    pub fn into_owned(self) -> CteDef<'static> {
        CteDef {
            name: self.name.into_owned(),
            columns: self.columns.into_iter().map(Ident::into_owned).collect(),
            query: Box::new(self.query.into_owned()),
            recursive: self.recursive,
            span: self.span,
        }
    }
}

impl SetOpBranch<'_> {
    pub fn into_owned(self) -> SetOpBranch<'static> {
        SetOpBranch {
            op: self.op,
            all: self.all,
            body: self.body.into_owned(),
            span: self.span,
        }
    }
}

impl SetOpQuery<'_> {
    pub fn into_owned(self) -> SetOpQuery<'static> {
        SetOpQuery {
            ctes: self.ctes.into_iter().map(CteDef::into_owned).collect(),
            first: Box::new(self.first.into_owned()),
            branches: self
                .branches
                .into_iter()
                .map(SetOpBranch::into_owned)
                .collect(),
            order_by: self
                .order_by
                .into_iter()
                .map(OrderByItem::into_owned)
                .collect(),
            limit: self.limit,
            nested: self.nested,
        }
    }
}

impl QueryBody<'_> {
    /// Marks a set operation as an operand of an outer one, through any `ORDER BY` / `LIMIT`
    /// wrappers around it.
    pub fn mark_set_op_operand(&mut self) {
        if let QueryBody::Union(u) = self {
            u.nested = true;
            if u.branches.is_empty() {
                u.first.mark_set_op_operand();
            }
        }
    }

    pub fn into_owned(self) -> QueryBody<'static> {
        match self {
            Self::Select(s) => QueryBody::Select(Box::new(s.into_owned())),
            Self::Union(u) => QueryBody::Union(Box::new(u.into_owned())),
        }
    }
}

impl JoinClause<'_> {
    pub fn into_owned(self) -> JoinClause<'static> {
        JoinClause {
            join_type: self.join_type,
            table: self.table.into_owned(),
            on: self.on.map(Expr::into_owned),
            is_comma: self.is_comma,
            natural: self.natural,
            using_cols: self.using_cols.into_iter().map(Ident::into_owned).collect(),
        }
    }
}

impl OrderByItem<'_> {
    pub fn into_owned(self) -> OrderByItem<'static> {
        OrderByItem {
            expr: self.expr.into_owned(),
            direction: self.direction,
        }
    }
}

impl SelectStmt<'_> {
    pub fn into_owned(self) -> SelectStmt<'static> {
        SelectStmt {
            ctes: self.ctes.into_iter().map(CteDef::into_owned).collect(),
            distinct: self.distinct,
            projection: self
                .projection
                .into_iter()
                .map(SelectProjectionItem::into_owned)
                .collect(),
            from: self.from.map(TableRef::into_owned),
            joins: self.joins.into_iter().map(JoinClause::into_owned).collect(),
            where_clause: self.where_clause.map(Expr::into_owned),
            group_by: self.group_by.into_iter().map(Expr::into_owned).collect(),
            rollup: self.rollup,
            into: self.into.into_iter().map(cow_into_owned).collect(),
            json_table: self.json_table,
            outfile: self.outfile.map(|f| {
                Box::new(IntoFile {
                    path: cow_into_owned(f.path),
                    ..IntoFile {
                        dump: f.dump,
                        path: Cow::Borrowed(""),
                        fields_terminated_by: f.fields_terminated_by,
                        fields_enclosed_by: f.fields_enclosed_by,
                        fields_optionally_enclosed: f.fields_optionally_enclosed,
                        fields_escaped_by: f.fields_escaped_by,
                        lines_starting_by: f.lines_starting_by,
                        lines_terminated_by: f.lines_terminated_by,
                    }
                })
            }),
            calc_found_rows: self.calc_found_rows,
            lock_of: self.lock_of.into_iter().map(Ident::into_owned).collect(),
            having: self.having.map(Expr::into_owned),
            order_by: self
                .order_by
                .into_iter()
                .map(OrderByItem::into_owned)
                .collect(),
            limit: self.limit,
            lock: self.lock,
        }
    }
}

impl CreateViewStmt<'_> {
    pub fn into_owned(self) -> CreateViewStmt<'static> {
        CreateViewStmt {
            or_replace: self.or_replace,
            name: self.name.into_owned(),
            columns: self.columns.into_iter().map(Ident::into_owned).collect(),
            query: self.query.into_owned(),
            definition_sql: cow_into_owned(self.definition_sql),
            check_option: self.check_option,
            temptable: self.temptable,
            invoker: self.invoker,
            must_exist: self.must_exist,
            span: self.span,
        }
    }
}

impl TriggerOrder<'_> {
    pub fn into_owned(self) -> TriggerOrder<'static> {
        match self {
            Self::Follows(id) => TriggerOrder::Follows(id.into_owned()),
            Self::Precedes(id) => TriggerOrder::Precedes(id.into_owned()),
        }
    }
}

impl TriggerDefiner<'_> {
    pub fn into_owned(self) -> TriggerDefiner<'static> {
        match self {
            Self::CurrentUser => TriggerDefiner::CurrentUser,
            Self::User(u) => TriggerDefiner::User(u.into_owned()),
        }
    }
}

impl TriggerSetTarget<'_> {
    pub fn into_owned(self) -> TriggerSetTarget<'static> {
        match self {
            Self::New {
                column,
                value,
                span,
            } => TriggerSetTarget::New {
                column: column.into_owned(),
                value: value.into_owned(),
                span,
            },
            Self::Old { column, span } => TriggerSetTarget::Old {
                column: column.into_owned(),
                span,
            },
            Self::UserVar { name, value, span } => TriggerSetTarget::UserVar {
                name: cow_into_owned(name),
                value: value.into_owned(),
                span,
            },
        }
    }
}

impl TriggerStmt<'_> {
    pub fn into_owned(self) -> TriggerStmt<'static> {
        match self {
            Self::Set(items) => TriggerStmt::Set(
                items
                    .into_iter()
                    .map(TriggerSetTarget::into_owned)
                    .collect(),
            ),
            Self::If {
                branches,
                else_body,
                span,
            } => TriggerStmt::If {
                branches: branches
                    .into_iter()
                    .map(|(cond, stmts)| {
                        (
                            cond.into_owned(),
                            stmts.into_iter().map(TriggerStmt::into_owned).collect(),
                        )
                    })
                    .collect(),
                else_body: else_body.into_iter().map(TriggerStmt::into_owned).collect(),
                span,
            },
            Self::Signal {
                sqlstate,
                message_text,
                mysql_errno,
                span,
            } => TriggerStmt::Signal {
                sqlstate: cow_into_owned(sqlstate),
                message_text: message_text.map(Expr::into_owned),
                mysql_errno: mysql_errno.map(Expr::into_owned),
                span,
            },
            Self::Dml(stmt) => TriggerStmt::Dml(Box::new(stmt.into_owned())),
        }
    }
}

impl CreateTriggerStmt<'_> {
    pub fn into_owned(self) -> CreateTriggerStmt<'static> {
        CreateTriggerStmt {
            definer: self.definer.map(TriggerDefiner::into_owned),
            if_not_exists: self.if_not_exists,
            name: self.name.into_owned(),
            timing: self.timing,
            event: self.event,
            table: self.table.into_owned(),
            order: self.order.map(TriggerOrder::into_owned),
            body: self.body.into_iter().map(TriggerStmt::into_owned).collect(),
            body_sql: cow_into_owned(self.body_sql),
            span: self.span,
        }
    }
}

impl CheckConstraintAst<'_> {
    pub fn into_owned(self) -> CheckConstraintAst<'static> {
        CheckConstraintAst {
            name: self.name.map(Ident::into_owned),
            expr_sql: cow_into_owned(self.expr_sql),
            expr: self.expr.into_owned(),
            enforced: self.enforced,
            only_column: self.only_column.map(Ident::into_owned),
            span: self.span,
        }
    }
}

impl InlineForeignKeyAst<'_> {
    pub fn into_owned(self) -> InlineForeignKeyAst<'static> {
        InlineForeignKeyAst {
            ref_table: self.ref_table.into_owned(),
            ref_column: self.ref_column.into_owned(),
            on_delete: self.on_delete,
            on_update: self.on_update,
            span: self.span,
        }
    }
}

impl ForeignKeyAst<'_> {
    pub fn into_owned(self) -> ForeignKeyAst<'static> {
        ForeignKeyAst {
            name: self.name.map(Ident::into_owned),
            columns: self.columns.into_iter().map(Ident::into_owned).collect(),
            ref_table: self.ref_table.into_owned(),
            ref_columns: self
                .ref_columns
                .into_iter()
                .map(Ident::into_owned)
                .collect(),
            on_delete: self.on_delete,
            on_update: self.on_update,
            span: self.span,
        }
    }
}

impl GeneratedColAst<'_> {
    pub fn into_owned(self) -> GeneratedColAst<'static> {
        GeneratedColAst {
            expr: self.expr.into_owned(),
            expr_sql: cow_into_owned(self.expr_sql),
            storage: self.storage,
        }
    }
}

impl IndexKeyPartAst<'_> {
    pub fn into_owned(self) -> IndexKeyPartAst<'static> {
        match self {
            Self::Column { ident, prefix_len } => IndexKeyPartAst::Column {
                ident: ident.into_owned(),
                prefix_len,
            },
            Self::Expr {
                expr,
                expr_sql,
                span,
            } => IndexKeyPartAst::Expr {
                expr: expr.into_owned(),
                expr_sql: cow_into_owned(expr_sql),
                span,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultExprAst<'a> {
    pub expr: Expr<'a>,
    pub sql: Cow<'a, str>,
}

impl DefaultExprAst<'_> {
    pub fn into_owned(self) -> DefaultExprAst<'static> {
        DefaultExprAst {
            expr: self.expr.into_owned(),
            sql: Cow::Owned(self.sql.into_owned()),
        }
    }
}

impl ColumnDefAst<'_> {
    pub fn into_owned(self) -> ColumnDefAst<'static> {
        ColumnDefAst {
            name: self.name.into_owned(),
            col_type: self.col_type,
            temporal_fsp: self.temporal_fsp,
            not_null: self.not_null,
            explicit_null: self.explicit_null,
            primary_key: self.primary_key,
            unique: self.unique,
            auto_increment: self.auto_increment,
            default_current_timestamp: self.default_current_timestamp,
            default_current_timestamp_fsp: self.default_current_timestamp_fsp,
            default_value: self.default_value.map(Expr::into_owned),
            default_expr: self.default_expr.map(|d| Box::new(d.into_owned())),
            on_update_now: self.on_update_now,
            comment: self.comment,
            references: self.references.map(InlineForeignKeyAst::into_owned),
            checks: self
                .checks
                .into_iter()
                .map(CheckConstraintAst::into_owned)
                .collect(),
            collation: self.collation,
            zerofill: self.zerofill,
            display_width: self.display_width,
            enum_values: self.enum_values,
            float_scale: self.float_scale,
            legacy_collation: self.legacy_collation,
            unsigned_number: self.unsigned_number,
            invisible: self.invisible,
            generated: self.generated.map(GeneratedColAst::into_owned),
        }
    }
}

impl TableIndexAst<'_> {
    pub fn into_owned(self) -> TableIndexAst<'static> {
        TableIndexAst {
            name: self.name.map(Ident::into_owned),
            key_parts: self
                .key_parts
                .into_iter()
                .map(IndexKeyPartAst::into_owned)
                .collect(),
            unique: self.unique,
            kind: self.kind,
            span: self.span,
            extra: self.extra,
        }
    }
}

impl CreateTableStmt<'_> {
    pub fn into_owned(self) -> CreateTableStmt<'static> {
        CreateTableStmt {
            if_not_exists: self.if_not_exists,
            temporary: self.temporary,
            table: self.table.into_owned(),
            columns: self
                .columns
                .into_iter()
                .map(ColumnDefAst::into_owned)
                .collect(),
            like: self.like.map(QualifiedTable::into_owned),
            table_pk: self.table_pk.into_iter().map(Ident::into_owned).collect(),
            table_indexes: self
                .table_indexes
                .into_iter()
                .map(TableIndexAst::into_owned)
                .collect(),
            foreign_keys: self
                .foreign_keys
                .into_iter()
                .map(ForeignKeyAst::into_owned)
                .collect(),
            check_constraints: self
                .check_constraints
                .into_iter()
                .map(CheckConstraintAst::into_owned)
                .collect(),
            auto_increment_start: self.auto_increment_start,
            default_collation: self.default_collation,
            primary_extra: self.primary_extra,
            comment: self.comment,
            legacy_collation: self.legacy_collation,
            source: self.source.map(|source| {
                Box::new(CreateSource {
                    mode: source.mode,
                    query: source.query.into_owned(),
                })
            }),
            warnings: self.warnings,
        }
    }
}

impl AlterTableAction<'_> {
    pub fn into_owned(self) -> AlterTableAction<'static> {
        match self {
            Self::MoveColumn { name, after } => AlterTableAction::MoveColumn {
                name: name.into_owned(),
                after: after.map(Ident::into_owned),
            },
            Self::SetColumnVisibility { name, visible } => AlterTableAction::SetColumnVisibility {
                name: name.into_owned(),
                visible,
            },
            Self::AlterColumnDefault {
                name,
                default,
                default_expr,
            } => AlterTableAction::AlterColumnDefault {
                name: name.into_owned(),
                default: default.map(Expr::into_owned),
                default_expr: default_expr.map(|default| Box::new(default.into_owned())),
            },
            Self::CheckDefaults => AlterTableAction::CheckDefaults,
            Self::AddPrimaryKey {
                columns,
                span,
                extra,
            } => AlterTableAction::AddPrimaryKey {
                columns: columns.into_iter().map(Ident::into_owned).collect(),
                span,
                extra,
            },
            Self::Option(option) => AlterTableAction::Option(option.into_owned()),
            Self::NumberRows(name) => AlterTableAction::NumberRows(name.into_owned()),
            Self::RenameIndex { old, new } => AlterTableAction::RenameIndex {
                old: old.into_owned(),
                new: new.into_owned(),
            },
            Self::AddColumn(c) => AlterTableAction::AddColumn(c.into_owned()),
            Self::DropColumn(i) => AlterTableAction::DropColumn(i.into_owned()),
            Self::ModifyColumn(c) => AlterTableAction::ModifyColumn(c.into_owned()),
            Self::ChangeColumn { old_name, new_col } => AlterTableAction::ChangeColumn {
                old_name: old_name.into_owned(),
                new_col: new_col.into_owned(),
            },
            Self::RenameColumn { old_name, new_name } => AlterTableAction::RenameColumn {
                old_name: old_name.into_owned(),
                new_name: new_name.into_owned(),
            },
            Self::DropPrimaryKey(s) => AlterTableAction::DropPrimaryKey(s),
            Self::RenameTable(t) => AlterTableAction::RenameTable(t.into_owned()),
            Self::AddIndex {
                name,
                key_parts,
                unique,
                kind,
                span,
                extra,
            } => AlterTableAction::AddIndex {
                name: name.map(Ident::into_owned),
                key_parts: key_parts
                    .into_iter()
                    .map(IndexKeyPartAst::into_owned)
                    .collect(),
                unique,
                kind,
                span,
                extra,
            },
            Self::DropIndex(i) => AlterTableAction::DropIndex(i.into_owned()),
            Self::AddForeignKey(fk) => AlterTableAction::AddForeignKey(fk.into_owned()),
            Self::DropForeignKey(i) => AlterTableAction::DropForeignKey(i.into_owned()),
            Self::AddCheck(c) => AlterTableAction::AddCheck(c.into_owned()),
            Self::DropCheck {
                name,
                is_generic_constraint,
            } => AlterTableAction::DropCheck {
                name: name.into_owned(),
                is_generic_constraint,
            },
            Self::AlterCheck {
                name,
                is_generic_constraint,
                enforced,
            } => AlterTableAction::AlterCheck {
                name: name.into_owned(),
                is_generic_constraint,
                enforced,
            },
            Self::DisableKeys => AlterTableAction::DisableKeys,
            Self::EnableKeys => AlterTableAction::EnableKeys,
            Self::SetDefaultCollation(c, legacy) => {
                AlterTableAction::SetDefaultCollation(c, legacy)
            }
            Self::ConvertToCharset { collation, legacy } => {
                AlterTableAction::ConvertToCharset { collation, legacy }
            }
        }
    }
}

impl AlterTableStmt<'_> {
    pub fn into_owned(self) -> AlterTableStmt<'static> {
        AlterTableStmt {
            table: self.table.into_owned(),
            actions: self
                .actions
                .into_iter()
                .map(AlterTableAction::into_owned)
                .collect(),
            warnings: self.warnings,
        }
    }
}

impl CreateIndexStmt<'_> {
    pub fn into_owned(self) -> CreateIndexStmt<'static> {
        CreateIndexStmt {
            name: self.name.into_owned(),
            table: self.table.into_owned(),
            key_parts: self
                .key_parts
                .into_iter()
                .map(IndexKeyPartAst::into_owned)
                .collect(),
            unique: self.unique,
            kind: self.kind,
            extra: self.extra,
            algorithm: self.algorithm,
            lock: self.lock,
        }
    }
}

impl AlterOption<'_> {
    pub fn into_owned(self) -> AlterOption<'static> {
        match self {
            Self::AutoIncrement(v) => AlterOption::AutoIncrement(v),
            Self::Comment(text) => AlterOption::Comment(text),
            Self::Rebuild => AlterOption::Rebuild,
            Self::Storage => AlterOption::Storage,
            Self::OrderBy(keys) => AlterOption::OrderBy(
                keys.into_iter()
                    .map(|(name, desc)| (name.into_owned(), desc))
                    .collect(),
            ),
            Self::Algorithm(v) => AlterOption::Algorithm(v),
            Self::Lock(v) => AlterOption::Lock(v),
        }
    }
}

impl DropIndexStmt<'_> {
    pub fn into_owned(self) -> DropIndexStmt<'static> {
        DropIndexStmt {
            name: self.name.into_owned(),
            table: self.table.into_owned(),
        }
    }
}

impl InsertSource<'_> {
    pub fn into_owned(self) -> InsertSource<'static> {
        match self {
            Self::Values(rows) => InsertSource::Values(
                rows.into_iter()
                    .map(|r| r.into_iter().map(Expr::into_owned).collect())
                    .collect(),
            ),
            Self::Query(q) => InsertSource::Query(Box::new(q.into_owned())),
        }
    }
}

impl Assignment<'_> {
    pub fn into_owned(self) -> Assignment<'static> {
        Assignment {
            table: self.table.map(Ident::into_owned),
            column: self.column.into_owned(),
            value: self.value.into_owned(),
        }
    }
}

impl InsertStmt<'_> {
    pub fn into_owned(self) -> InsertStmt<'static> {
        InsertStmt {
            mode: self.mode,
            table: self.table.into_owned(),
            columns: self.columns.into_iter().map(Ident::into_owned).collect(),
            source: self.source.into_owned(),
            row_alias: self.row_alias.map(Ident::into_owned),
            row_columns: self
                .row_columns
                .into_iter()
                .map(Ident::into_owned)
                .collect(),
            delayed: self.delayed,
            on_duplicate: self
                .on_duplicate
                .into_iter()
                .map(Assignment::into_owned)
                .collect(),
        }
    }
}

impl UpdateStmt<'_> {
    pub fn into_owned(self) -> UpdateStmt<'static> {
        UpdateStmt {
            ignore: self.ignore,
            table: self.table.into_owned(),
            alias: self.alias.map(Ident::into_owned),
            assignments: self
                .assignments
                .into_iter()
                .map(Assignment::into_owned)
                .collect(),
            where_clause: self.where_clause.map(Expr::into_owned),
            order_by: self
                .order_by
                .into_iter()
                .map(OrderByItem::into_owned)
                .collect(),
            limit: self.limit,
        }
    }
}

impl MultiUpdateStmt<'_> {
    pub fn into_owned(self) -> MultiUpdateStmt<'static> {
        MultiUpdateStmt {
            ignore: self.ignore,
            from: self.from.into_owned(),
            joins: self.joins.into_iter().map(JoinClause::into_owned).collect(),
            assignments: self
                .assignments
                .into_iter()
                .map(Assignment::into_owned)
                .collect(),
            where_clause: self.where_clause.map(Expr::into_owned),
        }
    }
}

impl DeleteStmt<'_> {
    pub fn into_owned(self) -> DeleteStmt<'static> {
        DeleteStmt {
            ignore: self.ignore,
            table: self.table.into_owned(),
            where_clause: self.where_clause.map(Expr::into_owned),
            order_by: self
                .order_by
                .into_iter()
                .map(OrderByItem::into_owned)
                .collect(),
            limit: self.limit,
        }
    }
}

impl MultiDeleteTarget<'_> {
    pub fn into_owned(self) -> MultiDeleteTarget<'static> {
        MultiDeleteTarget {
            schema: self.schema.map(Ident::into_owned),
            name: self.name.into_owned(),
        }
    }
}

impl MultiDeleteStmt<'_> {
    pub fn into_owned(self) -> MultiDeleteStmt<'static> {
        MultiDeleteStmt {
            ignore: self.ignore,
            targets: self
                .targets
                .into_iter()
                .map(MultiDeleteTarget::into_owned)
                .collect(),
            from: self.from.into_owned(),
            joins: self.joins.into_iter().map(JoinClause::into_owned).collect(),
            where_clause: self.where_clause.map(Expr::into_owned),
        }
    }
}

impl WindowFrameOffset<'_> {
    pub fn into_owned(self) -> WindowFrameOffset<'static> {
        match self {
            Self::Expr(e) => WindowFrameOffset::Expr(Box::new(e.into_owned())),
            Self::Interval { amount, unit } => WindowFrameOffset::Interval {
                amount: Box::new(amount.into_owned()),
                unit,
            },
        }
    }
}

impl<'a> WindowFrameBound<'a> {
    pub fn offset_expr(&self) -> Option<&Expr<'a>> {
        match self {
            Self::Preceding(WindowFrameOffset::Expr(e))
            | Self::Following(WindowFrameOffset::Expr(e))
            | Self::Preceding(WindowFrameOffset::Interval { amount: e, .. })
            | Self::Following(WindowFrameOffset::Interval { amount: e, .. }) => Some(e),
            Self::UnboundedPreceding | Self::CurrentRow | Self::UnboundedFollowing => None,
        }
    }

    pub fn into_owned(self) -> WindowFrameBound<'static> {
        match self {
            Self::UnboundedPreceding => WindowFrameBound::UnboundedPreceding,
            Self::Preceding(off) => WindowFrameBound::Preceding(off.into_owned()),
            Self::CurrentRow => WindowFrameBound::CurrentRow,
            Self::Following(off) => WindowFrameBound::Following(off.into_owned()),
            Self::UnboundedFollowing => WindowFrameBound::UnboundedFollowing,
        }
    }
}

impl<'a> WindowFrame<'a> {
    pub fn offset_exprs(&self) -> [Option<&Expr<'a>>; 2] {
        [self.start.offset_expr(), self.end.offset_expr()]
    }

    pub fn into_owned(self) -> WindowFrame<'static> {
        WindowFrame {
            unit: self.unit,
            start: self.start.into_owned(),
            end: self.end.into_owned(),
        }
    }
}

impl WindowSpec<'_> {
    pub fn into_owned(self) -> WindowSpec<'static> {
        WindowSpec {
            base: self.base.map(|b| Box::new((b.0.into_owned(), b.1))),
            partition_by: self
                .partition_by
                .into_iter()
                .map(Expr::into_owned)
                .collect(),
            order_by: self
                .order_by
                .into_iter()
                .map(OrderByItem::into_owned)
                .collect(),
            frame: self.frame.map(WindowFrame::into_owned),
        }
    }
}

impl Expr<'_> {
    pub fn into_owned(self) -> Expr<'static> {
        Expr {
            kind: self.kind.into_owned(),
            span: self.span,
        }
    }
}

impl ColumnRefAst<'_> {
    pub fn into_owned(self) -> ColumnRefAst<'static> {
        ColumnRefAst {
            schema: self.schema.map(Ident::into_owned),
            table: self.table.map(Ident::into_owned),
            column: self.column.into_owned(),
        }
    }
}

impl ExprKind<'_> {
    pub fn into_owned(self) -> ExprKind<'static> {
        match self {
            Self::NullLit => ExprKind::NullLit,
            Self::BoolLit(b) => ExprKind::BoolLit(b),
            Self::IntLit(n) => ExprKind::IntLit(n),
            Self::DecLit(s) => ExprKind::DecLit(cow_into_owned(s)),
            Self::StrLit(s) => ExprKind::StrLit(cow_into_owned(s)),
            Self::HexLit(b) => ExprKind::HexLit(b),
            Self::BitLit(v, w) => ExprKind::BitLit(v, w),
            Self::Placeholder(i) => ExprKind::Placeholder(i),
            Self::Column {
                schema,
                table,
                column,
            } => ExprKind::Column {
                schema: schema.map(|s| Box::new(s.into_owned())),
                table: table.map(Ident::into_owned),
                column: column.into_owned(),
            },
            Self::SysVar { scope, name } => ExprKind::SysVar {
                scope,
                name: cow_into_owned(name),
            },
            Self::UnaryPos(e) => ExprKind::UnaryPos(Box::new(e.into_owned())),
            Self::UnaryNeg(e) => ExprKind::UnaryNeg(Box::new(e.into_owned())),
            Self::UnaryBinary(e) => ExprKind::UnaryBinary(Box::new(e.into_owned())),
            Self::Not(e) => ExprKind::Not(Box::new(e.into_owned())),
            Self::Binary { op, left, right } => ExprKind::Binary {
                op,
                left: Box::new(left.into_owned()),
                right: Box::new(right.into_owned()),
            },
            Self::IsNull { expr, negated } => ExprKind::IsNull {
                expr: Box::new(expr.into_owned()),
                negated,
            },
            Self::Between {
                expr,
                low,
                high,
                negated,
            } => ExprKind::Between {
                expr: Box::new(expr.into_owned()),
                low: Box::new(low.into_owned()),
                high: Box::new(high.into_owned()),
                negated,
            },
            Self::InList {
                expr,
                list,
                negated,
            } => ExprKind::InList {
                expr: Box::new(expr.into_owned()),
                list: list.into_iter().map(Expr::into_owned).collect(),
                negated,
            },
            Self::Like {
                expr,
                pattern,
                escape,
                negated,
            } => ExprKind::Like {
                expr: Box::new(expr.into_owned()),
                pattern: Box::new(pattern.into_owned()),
                escape: escape.map(|e| Box::new(e.into_owned())),
                negated,
            },
            Self::Regexp {
                expr,
                pattern,
                negated,
            } => ExprKind::Regexp {
                expr: Box::new(expr.into_owned()),
                pattern: Box::new(pattern.into_owned()),
                negated,
            },
            Self::UserVar(s) => ExprKind::UserVar(cow_into_owned(s)),
            Self::AssignUserVar { name, value } => ExprKind::AssignUserVar {
                name: cow_into_owned(name),
                value: Box::new(value.into_owned()),
            },
            Self::Case {
                operand,
                when_clauses,
                else_expr,
            } => ExprKind::Case {
                operand: operand.map(|e| Box::new(e.into_owned())),
                when_clauses: when_clauses
                    .into_iter()
                    .map(|(w, t)| (w.into_owned(), t.into_owned()))
                    .collect(),
                else_expr: else_expr.map(|e| Box::new(e.into_owned())),
            },
            Self::FuncCall { name, args } => ExprKind::FuncCall {
                name: cow_into_owned(name),
                args: args.into_iter().map(Expr::into_owned).collect(),
            },
            Self::Aggregate {
                func,
                distinct,
                args,
            } => ExprKind::Aggregate {
                func,
                distinct,
                args: args.into_iter().map(Expr::into_owned).collect(),
            },
            Self::Window { func, args, over } => ExprKind::Window {
                func,
                args: args.into_iter().map(Expr::into_owned).collect(),
                over: over.into_owned(),
            },
            Self::GroupConcat {
                distinct,
                exprs,
                order_by,
                separator,
            } => ExprKind::GroupConcat {
                distinct,
                exprs: exprs.into_iter().map(Expr::into_owned).collect(),
                order_by: order_by.into_iter().map(OrderByItem::into_owned).collect(),
                separator: opt_cow_into_owned(separator),
            },
            Self::DateAddSub {
                base,
                amount,
                unit,
                add,
            } => ExprKind::DateAddSub {
                base: Box::new(base.into_owned()),
                amount: Box::new(amount.into_owned()),
                unit,
                add,
            },
            Self::Cast { expr, target } => ExprKind::Cast {
                expr: Box::new(expr.into_owned()),
                target,
            },
            Self::Collate { expr, collation } => ExprKind::Collate {
                expr: Box::new(expr.into_owned()),
                collation,
            },
            Self::ConvertUsing {
                expr,
                charset_binary,
            } => ExprKind::ConvertUsing {
                expr: Box::new(expr.into_owned()),
                charset_binary,
            },
            Self::ScalarSubquery(q) => ExprKind::ScalarSubquery(Box::new(q.into_owned())),
            Self::Exists { query, negated } => ExprKind::Exists {
                query: Box::new(query.into_owned()),
                negated,
            },
            Self::InSubquery {
                expr,
                query,
                negated,
            } => ExprKind::InSubquery {
                expr: Box::new(expr.into_owned()),
                query: Box::new(query.into_owned()),
                negated,
            },
            Self::QuantifiedSubquery {
                op,
                quantifier,
                expr,
                query,
            } => ExprKind::QuantifiedSubquery {
                op,
                quantifier,
                expr: Box::new(expr.into_owned()),
                query: Box::new(query.into_owned()),
            },
            Self::CurrentUser => ExprKind::CurrentUser,
            Self::ConnectionId => ExprKind::ConnectionId,
            Self::DefaultVal => ExprKind::DefaultVal,
            Self::SelectRef(idx) => ExprKind::SelectRef(idx),
            Self::MatchAgainst {
                columns,
                query,
                mode,
            } => ExprKind::MatchAgainst {
                columns: columns.into_iter().map(ColumnRefAst::into_owned).collect(),
                query: Box::new(query.into_owned()),
                mode,
            },
        }
    }
}

impl Statement<'_> {
    pub fn into_owned(self) -> Statement<'static> {
        match self {
            Self::Select(s) => Statement::Select(Box::new(s.into_owned())),
            Self::Union(u) => Statement::Union(Box::new(u.into_owned())),
            Self::Explain { options, body } => Statement::Explain {
                options,
                body: Box::new(body.into_owned()),
            },
            Self::CreateDatabase {
                if_not_exists,
                name,
                collation,
            } => Statement::CreateDatabase {
                if_not_exists,
                name: name.into_owned(),
                collation,
            },
            Self::AlterDatabase { name, collation } => Statement::AlterDatabase {
                name: name.map(Ident::into_owned),
                collation,
            },
            Self::DropDatabase { if_exists, name } => Statement::DropDatabase {
                if_exists,
                name: name.into_owned(),
            },
            Self::CreateTable(s) => Statement::CreateTable(Box::new(s.into_owned())),
            Self::DropTable {
                if_exists,
                temporary,
                tables,
            } => Statement::DropTable {
                if_exists,
                temporary,
                tables: tables.into_iter().map(QualifiedTable::into_owned).collect(),
            },
            Self::TruncateTable { table } => Statement::TruncateTable {
                table: table.into_owned(),
            },
            Self::AlterTable(s) => Statement::AlterTable(Box::new(s.into_owned())),
            Self::TableMaintenance { op, tables } => Statement::TableMaintenance {
                op,
                tables: tables.into_iter().map(QualifiedTable::into_owned).collect(),
            },
            Self::RenameTables(pairs) => Statement::RenameTables(
                pairs
                    .into_iter()
                    .map(|(a, b)| (a.into_owned(), b.into_owned()))
                    .collect(),
            ),
            Self::CreateView(v) => Statement::CreateView(Box::new(v.into_owned())),
            Self::DropView { if_exists, views } => Statement::DropView {
                if_exists,
                views: views.into_iter().map(QualifiedTable::into_owned).collect(),
            },
            Self::CreateTrigger(t) => Statement::CreateTrigger(Box::new(t.into_owned())),
            Self::DropTrigger { if_exists, name } => Statement::DropTrigger {
                if_exists,
                name: name.into_owned(),
            },
            Self::CreateIndex(i) => Statement::CreateIndex(Box::new(i.into_owned())),
            Self::DropIndex(i) => Statement::DropIndex(i.into_owned()),
            Self::Insert(i) => Statement::Insert(Box::new(i.into_owned())),
            Self::Update(u) => Statement::Update(Box::new(u.into_owned())),
            Self::MultiUpdate(u) => Statement::MultiUpdate(Box::new(u.into_owned())),
            Self::Delete(d) => Statement::Delete(Box::new(d.into_owned())),
            Self::MultiDelete(d) => Statement::MultiDelete(Box::new(d.into_owned())),
            Self::Set(s) => Statement::Set(s.into_owned()),
            Self::ShowWarnings => Statement::ShowWarnings,
            Self::StartTransaction {
                read_only,
                snapshot,
            } => Statement::StartTransaction {
                read_only,
                snapshot,
            },
            Self::EndTransaction {
                commit,
                chain,
                release,
            } => Statement::EndTransaction {
                commit,
                chain,
                release,
            },
            Self::ShowExtra { kind, like } => Statement::ShowExtra { kind, like },
            Self::ShowWhere { show, filter } => Statement::ShowWhere {
                show: Box::new(show.into_owned()),
                filter: Box::new(filter.into_owned()),
            },
            Self::ShowCreateTable(t) => Statement::ShowCreateTable(t.into_owned()),
            Self::ShowCreateView(t) => Statement::ShowCreateView(t.into_owned()),
            Self::ShowCreateTrigger(t) => Statement::ShowCreateTrigger(t.into_owned()),
            Self::ShowTriggers {
                database,
                like,
                where_clause,
            } => Statement::ShowTriggers {
                database: database.map(Ident::into_owned),
                like: opt_cow_into_owned(like),
                where_clause: where_clause.map(|e| Box::new(e.into_owned())),
            },
            Self::ShowCreateDatabase(d) => Statement::ShowCreateDatabase(d.into_owned()),
            Self::ShowCollation { like } => Statement::ShowCollation {
                like: opt_cow_into_owned(like),
            },
            Self::ShowCharset { like } => Statement::ShowCharset {
                like: opt_cow_into_owned(like),
            },
            Self::DescribeTable { table, full, like } => Statement::DescribeTable {
                table: table.into_owned(),
                full,
                like: opt_cow_into_owned(like),
            },
            Self::ShowIndexes { table } => Statement::ShowIndexes {
                table: table.into_owned(),
            },
            Self::ShowDatabases { like } => Statement::ShowDatabases {
                like: opt_cow_into_owned(like),
            },
            Self::ShowVariables { global, like } => Statement::ShowVariables { global, like },
            Self::ShowStatus { global, like } => Statement::ShowStatus { global, like },
            Self::ShowTableStatus { database, like } => Statement::ShowTableStatus {
                database: database.map(Ident::into_owned),
                like,
            },
            Self::Use(d) => Statement::Use(d.into_owned()),
            Self::Begin => Statement::Begin,
            Self::BeginConsistentSnapshot => Statement::BeginConsistentSnapshot,
            Self::Commit => Statement::Commit,
            Self::Rollback => Statement::Rollback,
            Self::Savepoint(s) => Statement::Savepoint(s.into_owned()),
            Self::RollbackToSavepoint(s) => Statement::RollbackToSavepoint(s.into_owned()),
            Self::ReleaseSavepoint(s) => Statement::ReleaseSavepoint(s.into_owned()),
            Self::LockTables(items) => {
                Statement::LockTables(items.into_iter().map(TableLockItem::into_owned).collect())
            }
            Self::UnlockTables => Statement::UnlockTables,
            Self::EmptyComment => Statement::EmptyComment,
            Self::CreateUser {
                if_not_exists,
                user,
                password,
                password_span,
                require_tls,
            } => Statement::CreateUser {
                if_not_exists,
                user: user.into_owned(),
                password: cow_into_owned(password),
                password_span,
                require_tls,
            },
            Self::AlterUser {
                if_exists,
                user,
                password,
                password_span,
                require_tls,
            } => Statement::AlterUser {
                if_exists,
                user: user.into_owned(),
                password: opt_cow_into_owned(password),
                password_span,
                require_tls,
            },
            Self::DropUser { if_exists, user } => Statement::DropUser {
                if_exists,
                user: user.into_owned(),
            },
            Self::Grant {
                privileges,
                target,
                user,
                with_grant_option,
            } => Statement::Grant {
                privileges,
                target: target.into_owned(),
                user: user.into_owned(),
                with_grant_option,
            },
            Self::Revoke {
                privileges,
                target,
                user,
            } => Statement::Revoke {
                privileges,
                target: target.into_owned(),
                user: user.into_owned(),
            },
            Self::ShowGrants { for_user } => Statement::ShowGrants {
                for_user: for_user.map(UserSpec::into_owned),
            },
            Self::ShowTables {
                full,
                database,
                like,
            } => Statement::ShowTables {
                full,
                database: database.map(Ident::into_owned),
                like: opt_cow_into_owned(like),
            },
            Self::ShowProcesslist { full } => Statement::ShowProcesslist { full },
            Self::KillQuery {
                connection_id,
                span,
            } => Statement::KillQuery {
                connection_id: Box::new(connection_id.into_owned()),
                span,
            },
            Self::KillConnection {
                connection_id,
                span,
            } => Statement::KillConnection {
                connection_id: Box::new(connection_id.into_owned()),
                span,
            },
            Self::BackupDatabase { output_dir } => Statement::BackupDatabase { output_dir },
            Self::ResetPersist {
                var_name,
                if_exists,
                span,
            } => Statement::ResetPersist {
                var_name: opt_cow_into_owned(var_name),
                if_exists,
                span,
            },
            Self::LoadData(ld) => Statement::LoadData(Box::new(LoadDataStmt {
                local: ld.local,
                file_name: ld.file_name,
                file_name_span: ld.file_name_span,
                duplicate_mode: ld.duplicate_mode,
                table: ld.table.into_owned(),
                charset: opt_cow_into_owned(ld.charset),
                fields_terminated_by: ld.fields_terminated_by,
                fields_enclosed_by: ld.fields_enclosed_by,
                fields_optionally_enclosed: ld.fields_optionally_enclosed,
                fields_escaped_by: ld.fields_escaped_by,
                lines_starting_by: ld.lines_starting_by,
                lines_terminated_by: ld.lines_terminated_by,
                ignore_lines: ld.ignore_lines,
                targets: ld
                    .targets
                    .into_iter()
                    .map(|t| match t {
                        LoadDataTarget::Column(c) => LoadDataTarget::Column(c.into_owned()),
                        LoadDataTarget::UserVar(n, s) => {
                            LoadDataTarget::UserVar(cow_into_owned(n), s)
                        }
                    })
                    .collect(),
                set_assignments: ld
                    .set_assignments
                    .into_iter()
                    .map(Assignment::into_owned)
                    .collect(),
            })),
            Self::AnalyzeTable { tables, local } => Statement::AnalyzeTable {
                tables: tables.into_iter().map(QualifiedTable::into_owned).collect(),
                local,
            },
            Self::ShowReplicaStatus => Statement::ShowReplicaStatus,
            Self::ShowReplicas => Statement::ShowReplicas,
            Self::StartReplica => Statement::StartReplica,
            Self::StopReplica => Statement::StopReplica,
            Self::PromoteReplica => Statement::PromoteReplica,
            Self::Shutdown => Statement::Shutdown,
            Self::Prepare { name, source } => Statement::Prepare {
                name: name.into_owned(),
                source: match source {
                    PrepareSource::Text(text) => PrepareSource::Text(cow_into_owned(text)),
                    PrepareSource::Variable(name) => PrepareSource::Variable(cow_into_owned(name)),
                },
            },
            Self::Execute { name, using } => Statement::Execute {
                name: name.into_owned(),
                using: using.into_iter().map(cow_into_owned).collect(),
            },
            Self::Deallocate { name } => Statement::Deallocate {
                name: name.into_owned(),
            },
            Self::Do(exprs) => Statement::Do(exprs.into_iter().map(Expr::into_owned).collect()),
            Self::MissingRoutine {
                kind,
                name,
                if_exists,
            } => Statement::MissingRoutine {
                kind,
                name: name.into_owned(),
                if_exists,
            },
        }
    }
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
