//! `sql_mode=ONLY_FULL_GROUP_BY`: in a grouped query every column outside an aggregate must be
//! fixed by the grouping, directly or through a key or a `WHERE` equality. It is checked for the
//! statement's own `SELECT` over base tables; a column that cannot be resolved there (of a view,
//! a derived table or an outer query) is let through.

use std::collections::HashSet;
use std::convert::Infallible;

use super::Session;
use crate::ast::{
    BinaryOp, Expr, ExprKind, JoinType, QualifiedTable, SelectProjectionItem, SelectStmt,
    Statement, TableRef, TableSource,
};
use crate::catalog::TableSchema;
use crate::error::{ErrorCategory, Span, SqlError};

/// A column of a table of the `FROM` clause.
type Col = (usize, usize);

struct From {
    /// The name the query knows the table by, and its database.
    tables: Vec<(String, String, TableSchema)>,
    /// Every table of the clause is a base table.
    complete: bool,
}

impl From {
    fn resolve(&self, e: &Expr<'_>) -> Option<Col> {
        let ExprKind::Column { table, column, .. } = &e.kind else {
            return None;
        };
        let mut found = None;
        for (i, (name, _, schema)) in self.tables.iter().enumerate() {
            if table
                .as_ref()
                .is_some_and(|t| !t.name.eq_ignore_ascii_case(name))
            {
                continue;
            }
            if let Some(c) = schema
                .columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(&column.name))
            {
                if found.is_some() || (table.is_none() && !self.complete) {
                    return None;
                }
                found = Some((i, c));
            }
        }
        found
    }

    fn name(&self, (t, c): Col) -> String {
        let (table, db, schema) = &self.tables[t];
        format!("{db}.{table}.{}", schema.columns[c].name)
    }
}

/// The expression without positions and with resolved columns, for comparing two of them.
fn normal<'a>(from: &From, e: &Expr<'a>) -> Expr<'a> {
    fn strip(from: &From, e: &mut Expr<'_>) {
        e.span = Span::new(0, 0, 1, 1);
        if let Some((t, c)) = from.resolve(e) {
            e.kind = ExprKind::SelectRef(t * 100_000 + c);
            return;
        }
        let _ = e.for_each_child_mut(&mut |child| {
            strip(from, child);
            Ok::<_, Infallible>(())
        });
    }
    let mut out = e.clone();
    strip(from, &mut out);
    out
}

fn has_aggregate(e: &Expr<'_>) -> bool {
    if matches!(
        e.kind,
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
    ) {
        return true;
    }
    let mut found = false;
    let _ = e.clone().for_each_child_mut(&mut |child| {
        found = found || has_aggregate(child);
        Ok::<_, Infallible>(())
    });
    found
}

/// The first column of `e` that `ok` does not allow.
fn loose_column(from: &From, e: &Expr<'_>, grouped: &[Expr<'_>], ok: &HashSet<Col>) -> Option<Col> {
    if grouped.contains(&normal(from, e)) {
        return None;
    }
    match &e.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => None,
        ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("ANY_VALUE") => None,
        ExprKind::Column { .. } => from.resolve(e).filter(|col| !ok.contains(col)),
        _ => {
            let mut loose = None;
            let _ = e.clone().for_each_child_mut(&mut |child| {
                loose = loose.or_else(|| loose_column(from, child, grouped, ok));
                Ok::<_, Infallible>(())
            });
            loose
        }
    }
}

fn conjuncts<'e, 'a>(e: &'e Expr<'a>, out: &mut Vec<&'e Expr<'a>>) {
    match &e.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            conjuncts(left, out);
            conjuncts(right, out);
        }
        _ => out.push(e),
    }
}

/// The columns the grouped columns determine.
fn determined(from: &From, select: &SelectStmt<'_>, mut ok: HashSet<Col>) -> HashSet<Col> {
    let mut terms = Vec::new();
    if let Some(filter) = &select.where_clause {
        conjuncts(filter, &mut terms);
    }
    for join in &select.joins {
        if let Some(on) = &join.on
            && !matches!(join.join_type, JoinType::Left | JoinType::Right)
        {
            conjuncts(on, &mut terms);
        }
    }
    let mut equal = Vec::new();
    for term in terms {
        let ExprKind::Binary {
            op: BinaryOp::Eq,
            left,
            right,
        } = &term.kind
        else {
            continue;
        };
        let constant = |e: &Expr<'_>| {
            matches!(
                e.kind,
                ExprKind::IntLit(_)
                    | ExprKind::StrLit(_)
                    | ExprKind::DecLit(_)
                    | ExprKind::Placeholder(_)
            )
        };
        match (from.resolve(left), from.resolve(right)) {
            (Some(a), Some(b)) => equal.push((a, b)),
            (Some(a), None) if constant(right) => {
                ok.insert(a);
            }
            (None, Some(b)) if constant(left) => {
                ok.insert(b);
            }
            _ => {}
        }
    }
    loop {
        let before = ok.len();
        for &(a, b) in &equal {
            if ok.contains(&a) {
                ok.insert(b);
            }
            if ok.contains(&b) {
                ok.insert(a);
            }
        }
        for (t, (_, _, schema)) in from.tables.iter().enumerate() {
            let pk = schema.pk_cols();
            let keyed = (!pk.is_empty() && pk.iter().all(|&c| ok.contains(&(t, c))))
                || schema.indexes.iter().any(|index| {
                    index.unique
                        && !index.has_expr_part()
                        && index
                            .columns
                            .iter()
                            .all(|&c| schema.columns[c].not_null && ok.contains(&(t, c)))
                });
            if keyed {
                ok.extend((0..schema.columns.len()).map(|c| (t, c)));
            }
        }
        if ok.len() == before {
            return ok;
        }
    }
}

fn group_error(errno: u16, message: String) -> SqlError {
    SqlError::new(ErrorCategory::Syntax, errno, "42000", message, None)
}

impl Session {
    pub(super) fn check_full_group_by(&self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        let Statement::Select(select) = stmt else {
            return Ok(());
        };
        let from = self.tables_of(select);
        if from.tables.is_empty() {
            return Ok(());
        }
        // The select list with wildcards written out.
        let mut list: Vec<(Expr<'_>, Option<&str>)> = Vec::new();
        for item in &select.projection {
            match item {
                SelectProjectionItem::Expr { expr, alias, .. } => {
                    list.push((expr.clone(), alias.as_ref().map(|a| a.name.as_ref())));
                }
                SelectProjectionItem::Wildcard { table, span, .. } => {
                    for (name, _, schema) in &from.tables {
                        if table
                            .as_ref()
                            .is_some_and(|t| !t.name.eq_ignore_ascii_case(name))
                        {
                            continue;
                        }
                        for (_, column) in schema.visible_columns() {
                            list.push((
                                Expr {
                                    kind: ExprKind::Column {
                                        schema: None,
                                        table: Some(crate::ast::Ident {
                                            name: name.clone().into(),
                                            quoted: true,
                                            span: *span,
                                        }),
                                        column: crate::ast::Ident {
                                            name: column.name.clone().into(),
                                            quoted: true,
                                            span: *span,
                                        },
                                    },
                                    span: *span,
                                },
                                None,
                            ));
                        }
                    }
                }
            }
        }
        // A position or an alias in `GROUP BY` / `ORDER BY` stands for its select item.
        let named = |e: &Expr<'_>| -> Option<usize> {
            match &e.kind {
                ExprKind::IntLit(n) => usize::try_from(*n)
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .filter(|&i| i < list.len()),
                ExprKind::Column {
                    table: None,
                    column,
                    ..
                } if from.resolve(e).is_none() => list.iter().position(|(_, alias)| {
                    alias.is_some_and(|a| a.eq_ignore_ascii_case(&column.name))
                }),
                _ => None,
            }
        };
        let aggregated = !select.group_by.is_empty()
            || list.iter().any(|(e, _)| has_aggregate(e))
            || select.order_by.iter().any(|o| has_aggregate(&o.expr));
        if aggregated {
            let mut grouped = Vec::new();
            let mut columns = HashSet::new();
            for e in &select.group_by {
                let e = named(e).map_or(e, |i| &list[i].0);
                columns.extend(from.resolve(e));
                grouped.push(normal(&from, e));
            }
            let ok = determined(&from, select, columns);
            let ordered = select
                .order_by
                .iter()
                .enumerate()
                .filter(|(_, o)| named(&o.expr).is_none())
                .map(|(i, o)| ("ORDER BY clause", i, &o.expr));
            let selected = list
                .iter()
                .enumerate()
                .map(|(i, (e, _))| ("SELECT list", i, e));
            for (clause, i, e) in selected.chain(ordered) {
                if let Some(col) = loose_column(&from, e, &grouped, &ok) {
                    let n = i + 1;
                    let name = from.name(col);
                    return Err(if select.group_by.is_empty() {
                        group_error(
                            1140,
                            format!(
                                "In aggregated query without GROUP BY, expression #{n} of {clause} contains nonaggregated column '{name}'; this is incompatible with sql_mode=only_full_group_by"
                            ),
                        )
                    } else {
                        group_error(
                            1055,
                            format!(
                                "Expression #{n} of {clause} is not in GROUP BY clause and contains nonaggregated column '{name}' which is not functionally dependent on columns in GROUP BY clause; this is incompatible with sql_mode=only_full_group_by"
                            ),
                        )
                    });
                }
            }
        } else if select.distinct {
            let shown: Vec<Expr<'_>> = list.iter().map(|(e, _)| normal(&from, e)).collect();
            let columns: HashSet<Col> = list.iter().filter_map(|(e, _)| from.resolve(e)).collect();
            for (i, order) in select.order_by.iter().enumerate() {
                if named(&order.expr).is_some() {
                    continue;
                }
                if let Some(col) = loose_column(&from, &order.expr, &shown, &columns) {
                    return Err(group_error(
                        3065,
                        format!(
                            "Expression #{} of ORDER BY clause is not in SELECT list, references column '{}' which is not in SELECT list; this is incompatible with DISTINCT",
                            i + 1,
                            from.name(col)
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn tables_of(&self, select: &SelectStmt<'_>) -> From {
        let mut from = From {
            tables: Vec::new(),
            complete: true,
        };
        let refs = select
            .from
            .iter()
            .chain(select.joins.iter().map(|j| &j.table));
        for table in refs {
            match self.base_table(select, table) {
                Some(found) => from.tables.push(found),
                None => from.complete = false,
            }
        }
        from
    }

    fn base_table(
        &self,
        select: &SelectStmt<'_>,
        table: &TableRef<'_>,
    ) -> Option<(String, String, TableSchema)> {
        let TableSource::Named { schema, name } = &table.source else {
            return None;
        };
        if schema.is_none()
            && select
                .ctes
                .iter()
                .any(|cte| cte.name.name.eq_ignore_ascii_case(&name.name))
        {
            return None;
        }
        let target = QualifiedTable {
            schema: schema.clone(),
            table: name.clone(),
        };
        let (db, _, found) = self.lookup_table_schema(&target, false).ok()?;
        let alias = table.alias.as_ref().unwrap_or(name);
        Some((alias.name.to_string(), db, found))
    }
}
