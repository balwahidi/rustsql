//! `LOCK TABLES t AS a` locks the name `a`: a statement under it has to use that name.

use std::collections::{HashMap, HashSet};

use crate::ast::{
    CteDef, InsertSource, JoinClause, QueryBody, SelectStmt, SetOpQuery, Statement, TableRef,
    TableSource,
};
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
    for (schema, table, alias, write) in names_in(stmt) {
        if is_temporary(schema, table) {
            continue;
        }
        let key = (
            schema.unwrap_or(session_db).to_ascii_lowercase(),
            table.to_owned(),
        );
        let Some(names) = locked.get(&key) else {
            continue;
        };
        let mut same = names.iter().filter(|(name, _)| name == alias).peekable();
        if same.peek().is_none() {
            return Err(SqlError::table_not_locked(alias));
        }
        if write && !same.any(|(_, for_writing)| *for_writing) {
            return Err(SqlError::table_locked_read_only(alias));
        }
    }
    Ok(())
}

/// Adds the names that `stmt`, a statement of a trigger, uses for its tables.
pub(super) fn add_names_of(stmt: &Statement<'_>, session_db: &str, locked: &mut LockedNames) {
    for (schema, table, alias, write) in names_in(stmt) {
        let db = schema.unwrap_or(session_db).to_ascii_lowercase();
        (locked.entry((db, table.to_owned())))
            .or_default()
            .push((alias.to_owned(), write));
    }
}

/// Adds the names that `body`, the query of a view, uses for its tables.
pub(super) fn add_names_in_query(
    body: &QueryBody<'_>,
    view_db: &str,
    write: bool,
    locked: &mut LockedNames,
) {
    let mut names = Names::default();
    names.add_query(body);
    for (schema, table, alias, _) in names.tables {
        let db = schema.unwrap_or(view_db).to_ascii_lowercase();
        (locked.entry((db, table.to_owned())))
            .or_default()
            .push((alias.to_owned(), write));
    }
}

/// A table in a `FROM` clause or a `DML` target: its database, name and alias, and whether the
/// statement changes it.
type Named<'a> = (Option<&'a str>, &'a str, &'a str, bool);

#[derive(Default)]
struct Names<'a> {
    tables: Vec<Named<'a>>,
    /// The names of common table expressions, which are no tables.
    ctes: HashSet<&'a str>,
}

fn names_in<'a>(stmt: &'a Statement<'_>) -> Vec<Named<'a>> {
    let mut names = Names::default();
    match stmt {
        Statement::Select(s) => names.add_select(s),
        Statement::Union(u) => names.add_union(u),
        Statement::Explain { body, .. } => names.add_query(body),
        Statement::Insert(s) => {
            let name = s.table.table_name();
            (names.tables).push((s.table.schema_name(), name, name, true));
            if let InsertSource::Query(query) = &s.source {
                names.add_query(query);
            }
        }
        Statement::Update(s) => {
            let name = s.table.table_name();
            let alias = s.alias.as_ref().map_or(name, |a| a.name.as_ref());
            (names.tables).push((s.table.schema_name(), name, alias, true));
        }
        Statement::Delete(s) => {
            let name = s.table.table_name();
            (names.tables).push((s.table.schema_name(), name, name, true));
        }
        Statement::MultiUpdate(s) => {
            names.add_from(&s.from, &s.joins);
            for table in &mut names.tables {
                table.3 = (s.assignments.iter())
                    .any(|a| a.table.as_ref().is_some_and(|t| t.name == table.2));
            }
        }
        Statement::MultiDelete(s) => {
            names.add_from(&s.from, &s.joins);
            for table in &mut names.tables {
                table.3 = s.targets.iter().any(|t| t.name.name == table.2);
            }
        }
        _ => {}
    }
    let Names { mut tables, ctes } = names;
    tables.retain(|(schema, table, ..)| schema.is_some() || !ctes.contains(table));
    tables
}

impl<'a> Names<'a> {
    fn add_from(&mut self, from: &'a TableRef<'_>, joins: &'a [JoinClause<'_>]) {
        for table in std::iter::once(from).chain(joins.iter().map(|j| &j.table)) {
            match &table.source {
                TableSource::Named { schema, name } => {
                    let name = name.name.as_ref();
                    let alias = table.alias.as_ref().map_or(name, |a| a.name.as_ref());
                    let schema = schema.as_ref().map(|s| s.name.as_ref());
                    self.tables.push((schema, name, alias, false));
                }
                TableSource::Derived(body) => self.add_query(body),
            }
        }
    }

    fn add_ctes(&mut self, ctes: &'a [CteDef<'_>]) {
        for cte in ctes {
            self.ctes.insert(cte.name.name.as_ref());
            self.add_query(&cte.query);
        }
    }

    fn add_select(&mut self, s: &'a SelectStmt<'_>) {
        self.add_ctes(&s.ctes);
        if let Some(from) = &s.from {
            self.add_from(from, &s.joins);
        }
    }

    fn add_union(&mut self, u: &'a SetOpQuery<'_>) {
        self.add_ctes(&u.ctes);
        self.add_query(&u.first);
        for branch in &u.branches {
            self.add_query(&branch.body);
        }
    }

    fn add_query(&mut self, body: &'a QueryBody<'_>) {
        match body {
            QueryBody::Select(s) => self.add_select(s),
            QueryBody::Union(u) => self.add_union(u),
        }
    }
}
