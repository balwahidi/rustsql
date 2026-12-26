//! `PREPARE` / `EXECUTE` / `DEALLOCATE PREPARE`, `DO`, routines that cannot exist, and the parts
//! of `SELECT` that only change what happens to its rows.

use std::io::Write as _;

use super::*;
use crate::ast::{IntoFile, PrepareSource};
use crate::exec::{ParamType, ParamTypes, bind_param_types, found_rows};

/// One statement of `PREPARE`.
#[derive(Debug)]
pub(super) struct SqlPrepared {
    sql: String,
    /// Where its unqualified tables are looked up.
    prepare_db: Option<String>,
    num_params: usize,
    param_types: ParamTypes,
    /// Its share of the server's `Prepared_stmt_count`.
    _slot: Option<crate::binary_proto::PreparedStmtSlot>,
}

fn unknown_statement(name: &str, command: &str) -> SqlError {
    SqlError::new(
        ErrorCategory::UnknownTable,
        1243,
        "HY000",
        format!("Unknown prepared statement handler ({name}) given to {command}"),
        None,
    )
}

pub(super) fn incorrect_execute_arguments() -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1210,
        "HY000",
        "Incorrect arguments to EXECUTE",
        None,
    )
}

fn is_integer_or_null(value: &Value) -> bool {
    matches!(
        value,
        Value::Null
            | Value::TinyInt(_)
            | Value::SmallInt(_)
            | Value::Int(_)
            | Value::BigInt(_)
            | Value::UInt(_)
    )
}

fn not_preparable() -> SqlError {
    SqlError::new(
        ErrorCategory::Unsupported,
        1295,
        "HY000",
        "This command is not supported in the prepared statement protocol yet",
        None,
    )
}

/// Whether the rows of `select` are simply sent to the client.
pub(super) fn is_plain_select(select: &SelectStmt<'_>) -> bool {
    select.into.is_empty() && select.outfile.is_none() && !select.calc_found_rows
}

fn done() -> QueryOutput {
    QueryOutput::Exec {
        matched_rows: 0,
        changed_rows: 0,
        affected_rows: 0,
    }
}

impl Session {
    /// Prepares a statement: how many parameters and which columns it has, and the types of the
    /// parameters.
    pub(crate) fn prepare_with_types(
        &mut self,
        sql: &str,
    ) -> Result<(usize, Vec<ColumnMeta>, ParamTypes), SqlError> {
        // Read first, so that a change while the statement is checked counts as a later one.
        let schema = self.settled_schema();
        let (num_params, columns) = self.prepare_statement(sql)?;
        let types = self.config.functions.take_param_types();
        let writes = num_params > 0
            && matches!(
                parse_statement_with_param_count(sql, &self.config),
                Ok((
                    Statement::Insert(_)
                        | Statement::Update(_)
                        | Statement::Delete(_)
                        | Statement::MultiUpdate(_)
                        | Statement::MultiDelete(_)
                        | Statement::CreateTable(_),
                    _,
                ))
            );
        let types = ParamTypes {
            types,
            schema,
            writes,
        };
        Ok((num_params, columns, types))
    }

    /// The version of the schema, if all tables that this session can see belong to it.
    fn settled_schema(&self) -> Option<u64> {
        if self.temp.is_some() || self.active_tx_has_staged_ddl() {
            return None;
        }
        Some(match &self.catalog {
            CatalogBackend::Shared(shared) => shared.schema_version(),
            CatalogBackend::Owned(catalog) => catalog.schema_version(),
        })
    }

    /// Gives `params` the types of their places. Those are found again if the schema may have
    /// changed since: `true` if `types` changed.
    pub(crate) fn bind_params(
        &mut self,
        sql: &str,
        prepare_db: Option<&str>,
        types: &mut ParamTypes,
        params: &mut [Value],
    ) -> bool {
        if params.is_empty() {
            return false;
        }
        let mut found = false;
        if types.schema.is_none() || types.schema != self.settled_schema() {
            let database = prepare_db.map(str::to_owned);
            let database = std::mem::replace(&mut self.config.database, database);
            // The execution reports what is wrong with the statement now.
            if let Ok((.., now)) = self.prepare_with_types(sql) {
                *types = now;
                found = true;
            }
            self.config.database = database;
        }
        bind_param_types(
            &types.types,
            params,
            types.writes && self.config.strict_mode,
        );
        found
    }

    pub(super) fn exec_prepare(
        &mut self,
        name: &Ident<'_>,
        source: &PrepareSource<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let key = name.name.to_ascii_lowercase();
        // The old statement of this name goes away even when the new one cannot be prepared.
        self.sql_prepared.remove(&key);
        let sql = match source {
            PrepareSource::Text(text) => text.to_string(),
            PrepareSource::Variable(var) => match self.user_vars.borrow().get(var) {
                None | Some(Value::Null) => "NULL".to_owned(),
                Some(Value::Text(text)) => text.clone(),
                Some(Value::Bytes(bytes)) => String::from_utf8_lossy(bytes).into_owned(),
                Some(other) => other.to_string(),
            },
        };
        match parse_statement_with_param_count(&sql, &self.config)?.0 {
            Statement::Prepare { .. }
            | Statement::Execute { .. }
            | Statement::Deallocate { .. }
            | Statement::Begin
            | Statement::BeginConsistentSnapshot
            | Statement::Savepoint(_)
            | Statement::RollbackToSavepoint(_)
            | Statement::ReleaseSavepoint(_)
            | Statement::Use(_)
            | Statement::ShowWarnings
            | Statement::LockTables(_)
            | Statement::UnlockTables
            | Statement::LoadData(_) => return Err(not_preparable()),
            Statement::EmptyComment => {
                return Err(SqlError::new(
                    ErrorCategory::Syntax,
                    1065,
                    "42000",
                    "Query was empty",
                    None,
                ));
            }
            Statement::MissingRoutine { kind, name, .. } => {
                return Err(self.missing_routine(kind, &name)?);
            }
            _ => {}
        }
        let (num_params, _, param_types) = self.prepare_with_types(&sql)?;
        let slot = match (&self.observability, &self.runtime_config) {
            (Some(observability), Some(config)) => Some(
                observability
                    .prepared_stmt_gauge()
                    .reserve(sql.len(), config.max_prepared_stmt_count())?,
            ),
            _ => None,
        };
        self.sql_prepared.insert(
            key,
            SqlPrepared {
                sql,
                prepare_db: self.config.database.clone(),
                num_params,
                param_types,
                _slot: slot,
            },
        );
        self.last_info = Some("Statement prepared".to_owned());
        Ok(done())
    }

    pub(super) fn exec_execute(
        &mut self,
        name: &Ident<'_>,
        using: &[Cow<'_, str>],
    ) -> Result<QueryOutput, SqlError> {
        let key = name.name.to_ascii_lowercase();
        let Some(prepared) = self.sql_prepared.get(&key) else {
            return Err(unknown_statement(&name.name, "EXECUTE"));
        };
        if using.len() != prepared.num_params {
            return Err(incorrect_execute_arguments());
        }
        let (sql, prepare_db) = (prepared.sql.clone(), prepared.prepare_db.clone());
        let mut param_types = prepared.param_types.clone();
        let mut params: Vec<Value> = {
            let vars = self.user_vars.borrow();
            using
                .iter()
                .map(|var| match vars.get(var) {
                    // A parameter that a string is bound to is text.
                    Some(Value::Bytes(bytes)) => match std::str::from_utf8(bytes) {
                        Ok(text) => Value::Text(text.to_owned()),
                        Err(_) => Value::Bytes(bytes.clone()),
                    },
                    value => value.cloned().unwrap_or(Value::Null),
                })
                .collect()
        };
        // Unlike a client, a user variable has to have an integer for `LIMIT ?`.
        let is_count = |place: &Option<ParamType>| place.is_some_and(ParamType::is_count);
        let mut counts = param_types.types.iter().zip(&params);
        if counts.any(|(place, value)| is_count(place) && !is_integer_or_null(value)) {
            return Err(incorrect_execute_arguments());
        }
        let found = self.bind_params(&sql, prepare_db.as_deref(), &mut param_types, &mut params);
        if found && let Some(prepared) = self.sql_prepared.get_mut(&key) {
            prepared.param_types = param_types;
        }
        let strings: Vec<bool> = params
            .iter()
            .map(|value| matches!(value, Value::Text(_)))
            .collect();
        self.execute_with_params_in_db_and_meta(&sql, &params, prepare_db.as_deref(), &strings)
            .map_err(|mut err| {
                if err.errno == 1690 && err.message.ends_with("'mysqld_stmt_execute'") {
                    err.message = "unsigned integer value is out of range in 'EXECUTE'".to_owned();
                }
                err
            })
    }

    pub(super) fn exec_deallocate(&mut self, name: &Ident<'_>) -> Result<QueryOutput, SqlError> {
        if self
            .sql_prepared
            .remove(&name.name.to_ascii_lowercase())
            .is_none()
        {
            return Err(unknown_statement(&name.name, "DEALLOCATE PREPARE"));
        }
        Ok(done())
    }

    /// `DO` is a `SELECT` whose rows nobody gets.
    pub(super) fn exec_do(
        &mut self,
        exprs: &[Expr<'_>],
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let mut select = crate::parser::bare_select(
            exprs
                .iter()
                .map(|expr| SelectProjectionItem::Expr {
                    expr: expr.clone(),
                    alias: None,
                    raw_text: Cow::Borrowed("DO"),
                })
                .collect(),
        );
        select.ctes = Vec::new();
        let statement = Statement::Select(Box::new(select));
        self.check_stmt_privileges(&statement)?;
        let Statement::Select(select) = &statement else {
            unreachable!("built above");
        };
        self.exec_query_stmt(QueryRef::Select(select), params)?;
        Ok(done())
    }

    /// The 1305 (or 1539) error for a routine or event of this name; none exists.
    fn missing_routine(&self, kind: &str, name: &QualifiedTable<'_>) -> Result<SqlError, SqlError> {
        let (code, state, message) = if kind == "EVENT" {
            (
                1539,
                "HY000",
                format!("Unknown event '{}'", name.table_name()),
            )
        } else {
            let db = name
                .schema_name()
                .or(self.config.database.as_deref())
                .ok_or_else(|| {
                    SqlError::new(
                        ErrorCategory::UnknownTable,
                        1046,
                        "3D000",
                        "No database selected",
                        None,
                    )
                })?;
            (
                1305,
                "42000",
                format!("{kind} {db}.{} does not exist", name.table_name()),
            )
        };
        Ok(SqlError::new(
            ErrorCategory::UnknownTable,
            code,
            state,
            message,
            None,
        ))
    }

    pub(super) fn exec_missing_routine(
        &mut self,
        kind: &str,
        name: &QualifiedTable<'_>,
        if_exists: bool,
    ) -> Result<QueryOutput, SqlError> {
        let error = self.missing_routine(kind, name)?;
        if !if_exists {
            return Err(error);
        }
        let message = if kind == "EVENT" {
            format!("Event {} does not exist", name.table_name())
        } else {
            error.message
        };
        self.last_warnings.push(WarningEntry {
            level: "Note",
            code: 1305,
            message,
        });
        Ok(done())
    }

    /// Warns of `SELECT ... INTO ... FOR UPDATE`.
    pub(super) fn warn_of_into(&mut self, select: &SelectStmt<'_>) {
        if select.into_before_lock {
            self.last_warnings.push(WarningEntry {
                level: "Warning",
                code: 3962,
                message: "The INTO clause is deprecated inside query blocks of query expressions \
                          and will be removed in a future release. Please move the INTO clause to \
                          the end of statement instead."
                    .to_owned(),
            });
        }
    }

    /// A query that is a statement, and may have `SQL_CALC_FOUND_ROWS`.
    pub(super) fn exec_query_body(
        &mut self,
        body: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let functions = self.config.functions.clone();
        let mut run = |body: &QueryBody<'_>| match body {
            QueryBody::Select(select) => self.exec_query_stmt(QueryRef::Select(select), params),
            QueryBody::Union(union) => self.exec_query_stmt(QueryRef::Union(union), params),
        };
        if !found_rows::is_counted(body) {
            return run(body);
        }
        found_rows::count_rows(body, &functions, params, run)
    }

    /// `SQL_CALC_FOUND_ROWS`, `INTO OUTFILE` and `DUMPFILE`.
    pub(super) fn exec_select_extended(
        &mut self,
        select: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let mut plain = select.clone();
        plain.outfile = None;
        if plain.into.is_empty() {
            self.warn_of_into(select);
        }
        let output = self.exec_query_body(&QueryBody::Select(Box::new(plain)), params)?;
        let Some(file) = &select.outfile else {
            return Ok(output);
        };
        let QueryOutput::Rows { rows, .. } = output else {
            unreachable!("a SELECT returns rows");
        };
        self.write_into_file(file, &rows)
    }

    fn write_into_file(
        &mut self,
        file: &IntoFile<'_>,
        rows: &[Vec<Value>],
    ) -> Result<QueryOutput, SqlError> {
        if !self.caller_has_super() {
            return Err(SqlError::super_privilege_required(None));
        }
        let secure_dir = self.secure_import_dir()?.to_path_buf();
        if file.dump && rows.len() > 1 {
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                1172,
                "42000",
                "Result consisted of more than one row",
                None,
            ));
        }
        let mut bytes = Vec::new();
        for row in rows {
            encode_file_row(file, row, &mut bytes);
        }
        let mut out = crate::load_data::create_secure_file(&file.path, &secure_dir)?;
        out.write_all(&bytes).map_err(|e| {
            SqlError::load_data_file_error(format!("Failed to write file '{}': {e}", file.path))
        })?;
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: rows.len() as u64,
        })
    }

    /// MySQL warns about the first optimizer hint it does not know. Known hints only advise.
    pub(super) fn warn_unknown_optimizer_hint(&mut self, sql: &str) {
        if let Some((rest, line)) = unknown_optimizer_hint(sql) {
            self.last_warnings.push(WarningEntry {
                level: "Warning",
                code: 1064,
                message: format!("Optimizer hint syntax error near '{rest}' at line {line}"),
            });
        }
    }
}

const OPTIMIZER_HINTS: &[&str] = &[
    "BKA",
    "BNL",
    "DERIVED_CONDITION_PUSHDOWN",
    "GROUP_INDEX",
    "HASH_JOIN",
    "INDEX",
    "INDEX_MERGE",
    "JOIN_FIXED_ORDER",
    "JOIN_INDEX",
    "JOIN_ORDER",
    "JOIN_PREFIX",
    "JOIN_SUFFIX",
    "MAX_EXECUTION_TIME",
    "MERGE",
    "MRR",
    "NO_BKA",
    "NO_BNL",
    "NO_DERIVED_CONDITION_PUSHDOWN",
    "NO_GROUP_INDEX",
    "NO_HASH_JOIN",
    "NO_ICP",
    "NO_INDEX",
    "NO_INDEX_MERGE",
    "NO_JOIN_INDEX",
    "NO_MERGE",
    "NO_MRR",
    "NO_ORDER_INDEX",
    "NO_RANGE_OPTIMIZATION",
    "NO_SEMIJOIN",
    "NO_SKIP_SCAN",
    "ORDER_INDEX",
    "QB_NAME",
    "RESOURCE_GROUP",
    "SEMIJOIN",
    "SET_VAR",
    "SKIP_SCAN",
    "SUBQUERY",
];

/// The statement text from the first unknown hint of the `/*+ ... */` that follows the first
/// keyword, and the line it is on.
fn unknown_optimizer_hint(sql: &str) -> Option<(&str, usize)> {
    let start = sql.trim_start();
    let keyword = start.split(|c: char| !c.is_ascii_alphabetic()).next()?;
    if !["SELECT", "INSERT", "UPDATE", "DELETE", "REPLACE"]
        .iter()
        .any(|k| keyword.eq_ignore_ascii_case(k))
    {
        return None;
    }
    let comment = start[keyword.len()..].trim_start().strip_prefix("/*+")?;
    let mut rest = &comment[..comment.find("*/")?];
    let mut depth = 0usize;
    while let Some(c) = rest.chars().next() {
        if depth == 0 && (c.is_ascii_alphabetic() || c == '_') {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            if !OPTIMIZER_HINTS
                .iter()
                .any(|hint| rest[..end].eq_ignore_ascii_case(hint))
            {
                // `rest` points into `sql`, so this is its offset there.
                let offset = rest.as_ptr() as usize - sql.as_ptr() as usize;
                return Some((&sql[offset..], 1 + sql[..offset].matches('\n').count()));
            }
            rest = &rest[end..];
            continue;
        }
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        rest = &rest[c.len_utf8()..];
    }
    None
}

fn encode_file_row(file: &IntoFile<'_>, row: &[Value], out: &mut Vec<u8>) {
    let escape = file.fields_escaped_by.bytes().next();
    let quote = file.fields_enclosed_by.bytes().next();
    let field_end = file.fields_terminated_by.bytes().next();
    let line_end = file.lines_terminated_by.bytes().next();
    out.extend_from_slice(file.lines_starting_by.as_bytes());
    for (i, value) in row.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(file.fields_terminated_by.as_bytes());
        }
        let text;
        let (bytes, is_string): (&[u8], bool) = match value {
            Value::Null => {
                match (file.dump, escape) {
                    (true, _) => {}
                    (false, Some(escape)) => out.extend_from_slice(&[escape, b'N']),
                    (false, None) => out.extend_from_slice(b"NULL"),
                }
                continue;
            }
            Value::Text(s) => (s.as_bytes(), true),
            Value::Bytes(b) => (b, true),
            Value::Json(s) => (s.as_bytes(), true),
            Value::Enum { label, .. } | Value::Set { label, .. } => (label.as_bytes(), true),
            other => {
                text = other.to_string();
                (text.as_bytes(), false)
            }
        };
        if file.dump {
            out.extend_from_slice(bytes);
            continue;
        }
        let quote = quote.filter(|_| is_string || !file.fields_optionally_enclosed);
        out.extend(quote);
        for &byte in bytes {
            let special = byte == 0
                || Some(byte) == escape
                || match quote {
                    Some(quote) => byte == quote,
                    None => Some(byte) == field_end || Some(byte) == line_end,
                };
            if let Some(escape) = escape
                && special
            {
                out.push(escape);
                out.push(if byte == 0 { b'0' } else { byte });
            } else {
                out.push(byte);
            }
        }
        out.extend(quote);
    }
    out.extend_from_slice(file.lines_terminated_by.as_bytes());
}

/// Error 1093: `UPDATE` and `DELETE` may not read the table they change in a subquery, and
/// neither may the rows of `INSERT ... VALUES`. A derived table is read before anything changes,
/// so it is allowed, except in `ON DUPLICATE KEY UPDATE`.
pub(super) fn check_target_not_read(
    stmt: &Statement<'_>,
    current_db: Option<&str>,
) -> Result<(), SqlError> {
    let mut targets: Vec<(Option<&str>, &str)> = Vec::new();
    let mut exprs: Vec<&Expr<'_>> = Vec::new();
    let mut upserts: Vec<&Expr<'_>> = Vec::new();
    match stmt {
        Statement::Insert(insert) => {
            if let InsertSource::Values(rows) = &insert.source {
                targets.push((insert.table.schema_name(), insert.table.table_name()));
                exprs.extend(rows.iter().flatten());
                upserts.extend(insert.on_duplicate.iter().map(|a| &a.value));
            }
        }
        Statement::Update(update) => {
            targets.push((update.table.schema_name(), update.table.table_name()));
            exprs.extend(update.assignments.iter().map(|a| &a.value));
            exprs.extend(update.where_clause.iter());
            exprs.extend(update.order_by.iter().map(|item| &item.expr));
        }
        Statement::Delete(delete) => {
            targets.push((delete.table.schema_name(), delete.table.table_name()));
            exprs.extend(delete.where_clause.iter());
            exprs.extend(delete.order_by.iter().map(|item| &item.expr));
        }
        Statement::MultiUpdate(update) => {
            let tables =
                || std::iter::once(&update.from).chain(update.joins.iter().map(|j| &j.table));
            for assignment in &update.assignments {
                let qualifier = assignment.table.as_ref().map(|t| t.name.as_ref());
                for table in tables() {
                    let name = table.alias.as_ref().or_else(|| table.table_name_ident());
                    if let (Some(real), Some(name)) = (table.table_name_ident(), name)
                        && qualifier.is_some_and(|q| q.eq_ignore_ascii_case(&name.name))
                    {
                        targets.push((table.schema_name(), real.name.as_ref()));
                    }
                }
                exprs.push(&assignment.value);
            }
            exprs.extend(update.where_clause.iter());
        }
        Statement::MultiDelete(delete) => {
            for target in &delete.targets {
                let real = std::iter::once(&delete.from)
                    .chain(delete.joins.iter().map(|j| &j.table))
                    .find(|table| {
                        table
                            .alias
                            .as_ref()
                            .or_else(|| table.table_name_ident())
                            .is_some_and(|n| n.name.eq_ignore_ascii_case(&target.name.name))
                    });
                if let Some(table) = real
                    && let Some(name) = table.table_name_ident()
                {
                    targets.push((table.schema_name(), name.name.as_ref()));
                }
            }
            exprs.extend(delete.where_clause.iter());
        }
        _ => {}
    }
    let upserts = upserts.into_iter().map(|expr| (expr, true));
    for (expr, derived) in exprs.into_iter().map(|expr| (expr, false)).chain(upserts) {
        if !crate::exec::expr_has_subquery(expr) {
            continue;
        }
        let mut read = SubqueryTables {
            derived,
            names: Vec::new(),
        };
        collect_subquery_tables(&mut expr.clone(), &HashSet::new(), &mut read);
        for (schema, table) in &targets {
            let db = schema.or(current_db).unwrap_or(DEFAULT_DATABASE);
            if read.names.iter().any(|(read_db, read_table, aliased)| {
                // MySQL lets the rows of an `INSERT` read its table under another name.
                !(*aliased && matches!(stmt, Statement::Insert(_)))
                    && read_table.eq_ignore_ascii_case(table)
                    && read_db
                        .as_deref()
                        .or(current_db)
                        .unwrap_or(DEFAULT_DATABASE)
                        .eq_ignore_ascii_case(db)
            }) {
                return Err(SqlError::new(
                    ErrorCategory::Unsupported,
                    1093,
                    "HY000",
                    format!("You can't specify target table '{table}' for update in FROM clause"),
                    None,
                ));
            }
        }
    }
    Ok(())
}

struct SubqueryTables {
    /// Whether to look into derived tables and `WITH` tables.
    derived: bool,
    /// Schema, name, and whether the reference has an alias.
    names: Vec<(Option<String>, String, bool)>,
}

/// The base tables the subqueries of `expr` read.
fn collect_subquery_tables(expr: &mut Expr<'_>, ctes: &HashSet<String>, out: &mut SubqueryTables) {
    match &mut expr.kind {
        ExprKind::ScalarSubquery(body) => collect_body_tables(body, ctes, out),
        ExprKind::Exists { query, .. }
        | ExprKind::InSubquery { query, .. }
        | ExprKind::QuantifiedSubquery { query, .. } => collect_body_tables(query, ctes, out),
        _ => {}
    }
    let _ = expr.for_each_child_mut::<()>(&mut |child| {
        collect_subquery_tables(child, ctes, out);
        Ok(())
    });
}

fn collect_body_tables(
    body: &mut QueryBody<'_>,
    outer: &HashSet<String>,
    out: &mut SubqueryTables,
) {
    let own = match body {
        QueryBody::Select(select) => &select.ctes,
        QueryBody::Union(union) => &union.ctes,
    };
    let mut ctes = outer.clone();
    ctes.extend(own.iter().map(|c| c.name.name.to_ascii_lowercase()));
    if out.derived {
        let own = match body {
            QueryBody::Select(select) => &mut select.ctes,
            QueryBody::Union(union) => &mut union.ctes,
        };
        for cte in own {
            collect_body_tables(&mut cte.query, &ctes, out);
        }
    }
    match body {
        QueryBody::Select(select) => collect_select_tables(select, &ctes, out),
        QueryBody::Union(union) => {
            collect_body_tables(&mut union.first, &ctes, out);
            for branch in &mut union.branches {
                collect_body_tables(&mut branch.body, &ctes, out);
            }
        }
    }
}

fn collect_select_tables(
    select: &mut SelectStmt<'_>,
    ctes: &HashSet<String>,
    out: &mut SubqueryTables,
) {
    for table in (select.from.iter_mut()).chain(select.joins.iter_mut().map(|j| &mut j.table)) {
        match &mut table.source {
            TableSource::Named { schema, name }
                if schema.is_some() || !ctes.contains(&name.name.to_ascii_lowercase()) =>
            {
                out.names.push((
                    schema.as_ref().map(|s| s.name.to_string()),
                    name.name.to_string(),
                    table.alias.is_some(),
                ));
            }
            TableSource::Derived(query) if out.derived => collect_body_tables(query, ctes, out),
            _ => {}
        }
    }
    let exprs = select
        .projection
        .iter_mut()
        .filter_map(|item| match item {
            SelectProjectionItem::Expr { expr, .. } => Some(expr),
            _ => None,
        })
        .chain(select.joins.iter_mut().filter_map(|j| j.on.as_mut()))
        .chain(select.where_clause.iter_mut())
        .chain(select.having.iter_mut());
    for expr in exprs {
        collect_subquery_tables(expr, ctes, out);
    }
}
