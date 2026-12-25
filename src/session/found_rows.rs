//! `SQL_CALC_FOUND_ROWS`: `FOUND_ROWS()` counts the rows that a query has without its `LIMIT`.

use super::*;
use crate::ast::{LimitClause, LimitParam};

/// The `SELECT` that comes first in a query, which is the one that may say `SQL_CALC_FOUND_ROWS`.
fn first_select<'q, 'a>(query: &'q mut QueryBody<'a>) -> &'q mut SelectStmt<'a> {
    match query {
        QueryBody::Select(select) => select,
        QueryBody::Union(union) => first_select(&mut union.first),
    }
}

/// `union` without its `SQL_CALC_FOUND_ROWS` and `LIMIT`, or `None` if it does not say so.
fn uncounted_union<'a>(union: &SetOpQuery<'a>) -> Option<SetOpQuery<'a>> {
    let mut first = &union.first;
    let counts = loop {
        match first.as_ref() {
            QueryBody::Select(select) => break select.calc_found_rows,
            QueryBody::Union(union) => first = &union.first,
        }
    };
    counts.then(|| {
        let mut plain = union.clone();
        first_select(&mut plain.first).calc_found_rows = false;
        plain.limit = None;
        plain
    })
}

impl Session {
    /// Runs a `SELECT` that may say `SQL_CALC_FOUND_ROWS`.
    pub(super) fn exec_counting_select(
        &mut self,
        select: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        if !select.calc_found_rows {
            return self.exec_query_stmt(QueryRef::Select(select), params);
        }
        let mut plain = select.clone();
        plain.calc_found_rows = false;
        plain.limit = None;
        let mut output = self.exec_query_stmt(QueryRef::Select(&plain), params)?;
        self.count_found_rows(&mut output, select.limit.as_ref(), params)?;
        Ok(output)
    }

    pub(super) fn exec_union(
        &mut self,
        union: &SetOpQuery<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let Some(plain) = uncounted_union(union) else {
            return self.exec_query_stmt(QueryRef::Union(union), params);
        };
        let mut output = self.exec_query_stmt(QueryRef::Union(&plain), params)?;
        self.count_found_rows(&mut output, union.limit.as_ref(), params)?;
        Ok(output)
    }

    /// Counts the rows of a query that ran without its `limit`, and takes those that it leaves.
    fn count_found_rows(
        &mut self,
        output: &mut QueryOutput,
        limit: Option<&LimitClause>,
        params: &[Value],
    ) -> Result<(), SqlError> {
        self.last_warnings.push(WarningEntry {
            level: "Warning",
            code: 1287,
            message: "SQL_CALC_FOUND_ROWS is deprecated and will be removed in a future \
                      release. Consider using two separate queries instead."
                .to_owned(),
        });
        let QueryOutput::Rows { rows, .. } = output else {
            return Ok(());
        };
        self.config.functions.set_found_rows(rows.len() as u64);
        if let Some(limit) = limit {
            let number = |param: LimitParam| match param {
                LimitParam::Lit(n) => Ok(n),
                LimitParam::Placeholder(index, _) => params
                    .get(index)
                    .and_then(|value| value.to_string().parse::<usize>().ok())
                    .ok_or_else(dml_forms::incorrect_execute_arguments),
            };
            let (offset, count) = (number(limit.offset)?, number(limit.count)?);
            rows.drain(..offset.min(rows.len()));
            rows.truncate(count);
        }
        Ok(())
    }
}
