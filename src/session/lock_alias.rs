//! `LOCK TABLES t AS a` locks the name `a`: a statement under it has to use that name.

use std::collections::{HashMap, HashSet};

use crate::ast::{QueryBody, Statement, TableRef, TableSource};
use crate::error::SqlError;

/// The names each table `(database, table)` was locked under, and whether for writing.
pub(super) type LockedNames = HashMap<(String, String), Vec<(String, bool)>>;

/// Fails if a table in a `FROM` clause or a `DML` target uses a name that was not locked. Table
/// references inside subqueries are only checked by table, by the caller.
pub(super) fn check_locked_names(
    stmt: &Statement<'_>,
    locked: &LockedNames,
    session_db: &str,
    is_temporary: &dyn Fn(Option<&str>, &str) -> bool,
) -> Result<(), SqlError> {
    let mut refs: Vec<(Option<&str>, &str, &str, bool)> = Vec::new();
    let mut ctes = HashSet::new();
    match stmt {
        Statement::Select(s) => {
            ctes.extend(s.ctes.iter().map(|c| c.name.name.as_ref()));
            for table in s.from.iter().chain(s.joins.iter().map(|j| &j.table)) {
                from_table(table, false, &mut refs);
            }
        }
        Statement::Union(u) => {
            ctes.extend(u.ctes.iter().map(|c| c.name.name.as_ref()));
            from_query(&u.first, &mut refs);
            for branch in &u.branches {
                from_query(&branch.body, &mut refs);
            }
        }
        Statement::Insert(s) => {
            let name = s.table.table_name();
            refs.push((s.table.schema_name(), name, name, true));
        }
        Statement::Update(s) => {
            let name = s.table.table_name();
            let alias = s.alias.as_ref().map_or(name, |a| a.name.as_ref());
            refs.push((s.table.schema_name(), name, alias, true));
        }
        Statement::Delete(s) => {
            let name = s.table.table_name();
            refs.push((s.table.schema_name(), name, name, true));
        }
        Statement::MultiUpdate(s) => {
            for table in std::iter::once(&s.from).chain(s.joins.iter().map(|j| &j.table)) {
                from_table(table, false, &mut refs);
            }
            for r in &mut refs {
                r.3 = s
                    .assignments
                    .iter()
                    .any(|a| a.table.as_ref().is_some_and(|t| t.name == r.2));
            }
        }
        Statement::MultiDelete(s) => {
            for table in std::iter::once(&s.from).chain(s.joins.iter().map(|j| &j.table)) {
                from_table(table, false, &mut refs);
            }
            for r in &mut refs {
                r.3 = s.targets.iter().any(|t| t.name.name == r.2);
            }
        }
        _ => {}
    }
    for (schema, table, alias, write) in refs {
        if (schema.is_none() && ctes.contains(table)) || is_temporary(schema, table) {
            continue;
        }
        let key = (
            schema.unwrap_or(session_db).to_ascii_lowercase(),
            table.to_owned(),
        );
        let Some(names) = locked.get(&key) else {
            continue;
        };
        match names.iter().find(|(name, _)| name == alias) {
            None => return Err(SqlError::table_not_locked(alias)),
            Some((_, false)) if write => return Err(SqlError::table_locked_read_only(alias)),
            Some(_) => {}
        }
    }
    Ok(())
}

fn from_table<'a>(
    table: &'a TableRef<'_>,
    write: bool,
    refs: &mut Vec<(Option<&'a str>, &'a str, &'a str, bool)>,
) {
    match &table.source {
        TableSource::Named { schema, name } => {
            let name = name.name.as_ref();
            let alias = table.alias.as_ref().map_or(name, |a| a.name.as_ref());
            refs.push((schema.as_ref().map(|s| s.name.as_ref()), name, alias, write));
        }
        TableSource::Derived(body) => from_query(body, refs),
    }
}

fn from_query<'a>(
    body: &'a QueryBody<'_>,
    refs: &mut Vec<(Option<&'a str>, &'a str, &'a str, bool)>,
) {
    match body {
        QueryBody::Select(s) => {
            for table in s.from.iter().chain(s.joins.iter().map(|j| &j.table)) {
                from_table(table, false, refs);
            }
        }
        QueryBody::Union(u) => {
            from_query(&u.first, refs);
            for branch in &u.branches {
                from_query(&branch.body, refs);
            }
        }
    }
}
