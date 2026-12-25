//! Which clause of `FOR UPDATE OF a FOR SHARE OF b` locks which table of a `SELECT`.

use crate::ast::{QualifiedTable, SelectLockClause, SelectLockMode, SelectStmt, TableRef};
use crate::error::{ErrorCategory, Span, SqlError};

use super::other_tables;

fn error(errno: u16, message: String, span: Option<Span>) -> SqlError {
    SqlError::new(ErrorCategory::UnknownTable, errno, "HY000", message, span)
}

/// The name as MySQL shows it for a clause with `OF`.
fn shown(table: &QualifiedTable<'_>) -> String {
    match table.schema_name() {
        Some(schema) => format!("`{schema}`.`{}`", table.table_name()),
        None => format!("`{}`", table.table_name()),
    }
}

fn named_in_query<'t>(table: &'t TableRef<'_>) -> Option<&'t str> {
    let name = table.alias.as_ref().or_else(|| table.table_name_ident());
    name.map(|name| name.name.as_ref())
}

fn is_derived(table: &TableRef<'_>) -> bool {
    matches!(table.source, crate::ast::TableSource::Derived(_))
}

/// For each table of `stmt`, in the order of `FROM`, the clause that names it. Fails if a clause
/// names a table that is not there, or one that has a clause already.
///
/// Also has clauses for tables that take no locks: derived ones, temporary ones and the like.
pub(crate) fn clauses_by_table(
    stmt: &SelectStmt<'_>,
    session_db: Option<&str>,
) -> Result<Vec<Option<SelectLockClause>>, SqlError> {
    let tables: Vec<&TableRef<'_>> = (stmt.from.iter())
        .chain(stmt.joins.iter().map(|join| &join.table))
        .collect();
    if stmt.lock_of.is_empty() {
        return Ok(vec![stmt.lock; tables.len()]);
    }
    let mut found = vec![None; tables.len()];
    let twice = |name: String, clause: &SelectLockClause| {
        let message = format!("Table {name} appears in multiple locking clauses.");
        error(3569, message, Some(clause.span))
    };
    for locks in &stmt.lock_of {
        if locks.tables.is_empty() {
            for (table, clause) in tables.iter().zip(&mut found) {
                if clause.is_some() && !is_derived(table) {
                    let name = named_in_query(table).unwrap_or_default().to_owned();
                    return Err(twice(name, &locks.clause));
                }
                *clause = Some(locks.clause);
            }
        }
        for named in &locks.tables {
            // Names are compared as they are written, and an alias hides the name of the table.
            let place = tables.iter().position(|table| {
                named_in_query(table) == Some(named.table_name())
                    && named.schema_name().is_none_or(|schema| {
                        !is_derived(table) && table.schema_name().or(session_db) == Some(schema)
                    })
            });
            let Some(place) = place else {
                let message = format!("Unresolved table name {} in locking clause.", shown(named));
                return Err(error(3568, message, Some(named.span())));
            };
            if found[place].is_some() || is_derived(tables[place]) {
                return Err(twice(shown(named), &locks.clause));
            }
            found[place] = Some(locks.clause);
        }
    }
    Ok(found)
}

/// The tables of the server that `stmt` locks rows of, with how it locks them.
pub(crate) fn with_row_locks<'s, 'a>(
    stmt: &'s SelectStmt<'a>,
    session_db: Option<&str>,
) -> Result<Vec<(&'s TableRef<'a>, SelectLockClause)>, SqlError> {
    let clauses = clauses_by_table(stmt, session_db)?;
    let tables = (stmt.from.iter()).chain(stmt.joins.iter().map(|join| &join.table));
    Ok(tables
        .zip(clauses)
        .filter_map(|(table, clause)| Some((table, clause?)))
        .filter(|(table, _)| has_shared_rows(stmt, table, session_db))
        .collect())
}

/// Whether `table`, of the `FROM` of `stmt`, is a table or view of the server.
pub(crate) fn has_shared_rows(
    stmt: &SelectStmt<'_>,
    table: &TableRef<'_>,
    session_db: Option<&str>,
) -> bool {
    is_user_table(stmt, table, session_db) && !other_tables::is_temporary(table, session_db)
}

/// Whether `table`, of the `FROM` of `stmt`, names a table or view of a user.
pub(crate) fn is_user_table(
    stmt: &SelectStmt<'_>,
    table: &TableRef<'_>,
    session_db: Option<&str>,
) -> bool {
    let Some(name) = table.table_name_ident() else {
        return false;
    };
    let schema = table.schema_name();
    let is_cte =
        |name: &str| (stmt.ctes.iter()).any(|cte| cte.name.name.eq_ignore_ascii_case(name));
    !(schema.is_none() && is_cte(&name.name))
        && !(schema.or(session_db)).is_some_and(crate::catalog::is_reserved_database_name)
}

/// Whether some clause of `stmt` is `FOR UPDATE`.
pub(crate) fn locks_for_update(stmt: &SelectStmt<'_>) -> bool {
    let for_update = |clause: &SelectLockClause| clause.mode == SelectLockMode::Update;
    stmt.lock.as_ref().is_some_and(for_update)
        || stmt.lock_of.iter().any(|locks| for_update(&locks.clause))
}
