//! `IGNORE` of the statements that write row by row: a row that breaks a rule is left out, or
//! as it was, and gives a warning.

use super::*;

/// The result of writing one row, or `None` if the statement goes on without it.
pub(super) fn unless_ignored<T>(
    ignore: bool,
    config: &SessionConfig,
    result: Result<T, SqlError>,
) -> Result<Option<T>, SqlError> {
    match result {
        Err(err) if ignore && is_ignorable_dml_constraint(&err) => {
            config.functions.warn(err.errno, err.message);
            Ok(None)
        }
        result => result.map(Some),
    }
}

/// Leaves out a new row that breaks a rule, or gives the error if there is no `IGNORE` for it.
pub(super) fn skip_new_row(
    ignore: bool,
    config: &SessionConfig,
    err: SqlError,
    warnings: &mut Vec<WarningEntry>,
) -> Result<(), SqlError> {
    if !ignore || !is_ignorable_dml_constraint(&err) {
        return Err(err);
    }
    if is_uncounted(&err) {
        (config.functions).set_records(config.functions.records().saturating_sub(1));
    }
    warnings.push(warning_from_error(err));
    Ok(())
}

/// Whether MySQL leaves a new row with this error out of the `Records:` count.
pub(super) const fn is_uncounted(err: &SqlError) -> bool {
    matches!(err.errno, 1369 | 3819)
}

/// Leaves the row as it was that `ON DUPLICATE KEY UPDATE` cannot change, and gives the number of
/// affected rows that it counts for.
pub(super) fn skip_update(
    ignore: bool,
    config: &SessionConfig,
    err: SqlError,
    warnings: &mut Vec<WarningEntry>,
) -> Result<u64, SqlError> {
    if !ignore || !is_ignorable_dml_constraint(&err) {
        return Err(err);
    }
    warnings.push(warning_from_error(err));
    Ok(u64::from(config.found_rows))
}

/// Finds the first `NOT NULL` column that a `BEFORE` trigger has set to `NULL`. `had_value` says
/// whether the column had a value without the trigger.
pub(super) fn null_from_trigger(
    schema: &TableSchema,
    row: &[Value],
    had_value: impl Fn(usize) -> bool,
) -> Option<SqlError> {
    let mut columns = schema.columns.iter().enumerate();
    columns
        .find(|(idx, col)| {
            col.not_null
                && !col.is_generated()
                && matches!(row[*idx], Value::Null)
                && had_value(*idx)
        })
        .map(|(_, col)| SqlError::cannot_be_null(&col.name))
}

/// Gives the columns that a `BEFORE` trigger has set to `NULL` against their `NOT NULL` their zero
/// value, as `INSERT IGNORE ... SELECT` does.
pub(super) fn zero_from_trigger(
    schema: &TableSchema,
    row: &mut [Value],
    had_value: impl Fn(usize) -> bool,
    config: &SessionConfig,
) {
    for (idx, col) in schema.columns.iter().enumerate() {
        if col.not_null
            && !col.is_generated()
            && matches!(row[idx], Value::Null)
            && had_value(idx)
            && let Some(zero) = ignored_default(col)
        {
            let err = SqlError::cannot_be_null(&col.name);
            config.functions.warn(err.errno, err.message);
            row[idx] = zero;
        }
    }
}

/// What a trigger's `NULL` in a `NOT NULL` column does to the statement.
pub(super) enum AfterNull {
    /// It ends without an error and keeps the rows written so far.
    Stop,
    Fail(SqlError),
}

impl AfterNull {
    pub(super) fn of(err: SqlError, ignore: bool, session: &Session) -> Self {
        if !ignore {
            return Self::Fail(err);
        }
        session.config.functions.warn(err.errno, err.message);
        if session.active_trigger_ctx.is_none() {
            session.config.functions.stop();
        }
        Self::Stop
    }
}

/// The result of a statement that a trigger's `NULL` has stopped.
pub(super) const STOPPED: QueryOutput = QueryOutput::Exec {
    matched_rows: 0,
    changed_rows: 0,
    affected_rows: 0,
};

impl Session {
    /// Checks a row, as `BEFORE INSERT` triggers have left it, against the check options of the
    /// view and the `CHECK` constraints. MySQL does so before it looks for duplicates.
    pub(super) fn check_new_row(
        &mut self,
        db: &str,
        schema: &TableSchema,
        row: &[Value],
        omitted: &[bool],
        view_checks: &[(String, String, Expr<'static>)],
    ) -> Result<(), SqlError> {
        if view_checks.is_empty() && schema.check_constraints.is_empty() {
            return Ok(());
        }
        let mut row = row.to_vec();
        for (idx, col) in schema.columns.iter().enumerate() {
            if omitted.get(idx) == Some(&true)
                && matches!(row[idx], Value::Null)
                && let Some(zero) = omitted_default(col)
            {
                row[idx] = zero;
            }
        }
        // The row has no `AUTO_INCREMENT` value yet.
        if let Some(auto_inc) = schema.auto_increment_index()
            && row[auto_inc].as_u64().is_none_or(|id| id == 0)
        {
            row[auto_inc] = auto_inc_id_to_value(0, &schema.columns[auto_inc], 1)?;
            self.eval_view_checks_in_active_tx(db, view_checks, schema, &row)?;
            let name = &schema.columns[auto_inc].name;
            let mut checks = schema.check_constraints.iter();
            if checks.any(|check| check_constraint_references_column(&check.expr_sql, name)) {
                return Ok(());
            }
        } else {
            self.eval_view_checks_in_active_tx(db, view_checks, schema, &row)?;
        }
        match schema.check_constraints.is_empty() {
            true => Ok(()),
            false => eval_check_constraints(schema, &row, self.make_eval_ctx(), None),
        }
    }

    /// Puts the planned rows of a multi-table statement with `IGNORE` in the order in which the
    /// statement names their tables: MySQL then tries a parent before its children, too.
    pub(super) fn order_as_joined<T>(
        &self,
        from: &TableRef<'_>,
        joins: &[JoinClause<'_>],
        rows: &mut [T],
        key: impl Fn(&T) -> &str,
    ) {
        let tables: Vec<Option<String>> = std::iter::once(from)
            .chain(joins.iter().map(|join| &join.table))
            .map(|table| match &table.source {
                TableSource::Named { schema, name } => self.with_catalog(|cat| {
                    resolve_named_slot_key(
                        schema.as_ref(),
                        name,
                        self.config.database.as_deref(),
                        cat.databases_set(),
                        cat.effective_default_db(),
                    )
                }),
                _ => None,
            })
            .collect();
        let position =
            |row: &T| (tables.iter()).position(|table| table.as_deref() == Some(key(row)));
        rows.sort_by_key(position);
    }
}
