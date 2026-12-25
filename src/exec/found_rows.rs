//! `SQL_CALC_FOUND_ROWS`: counts the rows that a query has without its `LIMIT`.

use super::functions::SessionFunctions;
use super::*;
use crate::ast::{InsertSource, LimitClause, Statement};

/// What MySQL warns of when a statement has the option.
pub(crate) const DEPRECATED: &str = "SQL_CALC_FOUND_ROWS is deprecated and will be removed in a \
                                     future release. Consider using two separate queries instead.";

/// Whether the first `SELECT` of a query, the only one that may have it, has the option.
pub(crate) fn is_counted(body: &QueryBody<'_>) -> bool {
    match body {
        QueryBody::Select(select) => select.calc_found_rows,
        QueryBody::Union(union) => is_counted(&union.first),
    }
}

/// Whether the statement warns of the option.
pub(crate) fn is_used(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::Select(select) => select.calc_found_rows,
        Statement::Union(union) => is_counted(&union.first),
        Statement::Explain { body, .. } => is_counted(body),
        Statement::Insert(insert) => {
            matches!(&insert.source, InsertSource::Query(query) if is_counted(query))
        }
        Statement::CreateTable(create) => {
            (create.source.as_ref()).is_some_and(|source| is_counted(&source.query))
        }
        Statement::CreateView(view) => is_counted(&view.query),
        _ => false,
    }
}

/// Takes the option and the outermost `LIMIT` from a query. As in MySQL, that can be the `LIMIT` of
/// `(SELECT .. LIMIT 2) LIMIT 1` as well, but the one inside an operand of a set operation counts.
fn take_limits(body: &mut QueryBody<'_>, limits: &mut Vec<LimitClause>) {
    match body {
        QueryBody::Select(select) => {
            select.calc_found_rows = false;
            limits.extend(select.limit.take());
        }
        QueryBody::Union(union) => {
            limits.extend(union.limit.take());
            if union.branches.is_empty() && union.order_by.is_empty() {
                take_limits(&mut union.first, limits);
            } else {
                forget(&mut union.first);
            }
        }
    }
}

fn forget(body: &mut QueryBody<'_>) {
    match body {
        QueryBody::Select(select) => select.calc_found_rows = false,
        QueryBody::Union(union) => forget(&mut union.first),
    }
}

/// Runs a query that has the option, and lets `FOUND_ROWS()` return the number of its rows.
pub(crate) fn count_rows<'a>(
    body: &QueryBody<'a>,
    functions: &SessionFunctions,
    params: &[Value],
    run: impl FnOnce(&QueryBody<'a>) -> Result<QueryOutput, SqlError>,
) -> Result<QueryOutput, SqlError> {
    let mut whole = body.clone();
    let mut limits = Vec::new();
    take_limits(&mut whole, &mut limits);
    let limits: Vec<_> = (limits.into_iter().rev())
        .map(|limit| limit.resolve(params))
        .collect::<Result<_, _>>()?;
    let mut output = run(&whole)?;
    if let QueryOutput::Rows { rows, .. } = &mut output {
        functions.set_found_rows(rows.len() as u64);
        for limit in limits {
            rows.drain(..limit.offset.min(rows.len()));
            rows.truncate(limit.count);
        }
    }
    Ok(output)
}

/// Notes what `FOUND_ROWS()` returns after a statement that wrote rows, or for which it stays what
/// it was `before`. Of other statements only those that return rows change it.
pub(crate) fn note_written(
    stmt: &Statement<'_>,
    output: &QueryOutput,
    functions: &SessionFunctions,
    before: u64,
) {
    let rows = match (stmt, output) {
        (Statement::Insert(insert), _) => match &insert.source {
            InsertSource::Query(query) if !is_counted(query) => functions.records(),
            _ => return,
        },
        (Statement::Update(_), QueryOutput::Exec { matched_rows, .. }) => *matched_rows,
        // MySQL counts the rows that the join sends to the client, which are none.
        (Statement::MultiUpdate(_) | Statement::MultiDelete(_), _) => 0,
        (Statement::Do(_), _) => 1,
        (Statement::CreateTable(_), _) => before,
        (Statement::Explain { options, .. }, _) if !options.analyze => before,
        _ => return,
    };
    functions.set_found_rows(rows);
}
