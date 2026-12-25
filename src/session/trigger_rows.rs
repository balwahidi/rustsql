//! The rows of an `INSERT` that fires triggers. As in MySQL, a row is computed after the triggers of
//! the rows before it have run, so its values follow the user variables that these set.

use super::*;
use crate::ast::CastType;
use crate::exec::{any_part, expr_has_user_var_assign, has_part, validate_dml_set_subquery};
use dml_syntax::RowTarget;

/// New rows that are still to be computed.
pub(super) enum NewRows<'s, 'a> {
    /// Nothing in them can change any more.
    Given(std::vec::IntoIter<Vec<Value>>),
    /// The rows of a `VALUES` list, and their table if some have subqueries.
    Values(std::slice::Iter<'s, Vec<Expr<'a>>>, Option<RowTarget>),
    /// The rows of a query, and values that are computed from them.
    Late(std::vec::IntoIter<Vec<Value>>, LateValues),
}

/// Values of a select list that read user variables.
pub(super) struct LateValues {
    /// The position of each of them in a row, and its expression. What it takes from the row of
    /// the query is a parameter.
    values: Vec<(usize, Expr<'static>)>,
    params: Vec<Value>,
    /// How many columns the table gets. The parameters come after them.
    width: usize,
}

impl NewRows<'_, '_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Given(rows) | Self::Late(rows, _) => rows.len(),
            Self::Values(rows, _) => rows.len(),
        }
    }
}

/// Whether a trigger can change the value of `expr`.
pub(super) fn reads_user_vars(expr: &Expr<'_>) -> bool {
    has_part(expr, &|kind| {
        matches!(kind, ExprKind::UserVar(_) | ExprKind::AssignUserVar { .. })
    })
}

/// A query without the values of its select list that read user variables.
struct Split {
    query: QueryBody<'static>,
    /// Each value and its place: from the start of the select list, or from the end if a `*` comes
    /// before it.
    values: Vec<(Place, Expr<'static>)>,
    /// How many values at the end of the select list are parameters of these.
    extra: usize,
}

enum Place {
    FromStart(usize),
    FromEnd(usize),
}

impl Session {
    /// Takes the values that read user variables out of a select list. `None` if there are none, or
    /// if MySQL computes them with the rest because the rows go through a temporary table.
    fn split_late_values(&self, query: &QueryBody<'_>, params: usize) -> Option<Split> {
        let QueryBody::Select(select) = query else {
            return None;
        };
        let is_late = |item: &SelectProjectionItem<'_>| matches!(item, SelectProjectionItem::Expr { expr, .. } if reads_user_vars(expr));
        let is_star =
            |item: &SelectProjectionItem<'_>| !matches!(item, SelectProjectionItem::Expr { .. });
        if select.distinct || select.json_table.is_some() || !select.projection.iter().any(is_late)
        {
            return None;
        }
        let mut select = (**select).clone().into_owned();
        let count = select.projection.len();
        let first_star = select.projection.iter().position(is_star).unwrap_or(count);
        let last_star = select.projection.iter().rposition(is_star);
        let mut given = Vec::new();
        let mut values = Vec::new();
        for index in 0..count {
            if !is_late(&select.projection[index]) {
                continue;
            }
            let place = match last_star {
                _ if index < first_star => Place::FromStart(index),
                Some(star) if index > star => Place::FromEnd(count - index),
                _ => return None,
            };
            let SelectProjectionItem::Expr { expr, alias, .. } = &mut select.projection[index]
            else {
                return None;
            };
            let is_this = |e: &Expr<'_>| match &e.kind {
                ExprKind::Column {
                    table: None,
                    column,
                    ..
                } => (alias.as_ref())
                    .is_some_and(|alias| alias.name.eq_ignore_ascii_case(&column.name)),
                _ => e.positional_literal() == Some(index as u64 + 1),
            };
            if (select.group_by.iter().chain(&select.having)).any(|e| any_part(e, &is_this)) {
                return None;
            }
            for item in &mut select.order_by {
                if is_this(&item.expr) && !expr_has_user_var_assign(expr) {
                    // The rows are sorted by the value before the first trigger runs.
                    item.expr = expr.clone();
                } else if any_part(&item.expr, &is_this) {
                    return None;
                }
            }
            let null = Expr {
                kind: ExprKind::NullLit,
                span: expr.span,
            };
            let mut value = std::mem::replace(expr, null);
            self.take_given(&mut value, params, &mut given)?;
            values.push((place, value));
        }
        let extra = given.len();
        (select.projection).extend(given.into_iter().map(|expr| SelectProjectionItem::Expr {
            expr,
            alias: None,
            raw_text: Cow::Borrowed("given"),
        }));
        Some(Split {
            query: QueryBody::Select(Box::new(select)),
            values,
            extra,
        })
    }

    /// Replaces the largest parts of `value` that read no user variable by parameters. `None` if a
    /// part that does cannot be computed without the query.
    fn take_given(
        &self,
        value: &mut Expr<'static>,
        params: usize,
        given: &mut Vec<Expr<'static>>,
    ) -> Option<()> {
        let mut take = |part: &mut Expr<'static>| {
            let kind = ExprKind::Placeholder(params + given.len());
            let span = part.span;
            given.push(std::mem::replace(part, Expr { kind, span }));
        };
        match &value.kind {
            ExprKind::NullLit
            | ExprKind::BoolLit(_)
            | ExprKind::IntLit(_)
            | ExprKind::DecLit(_)
            | ExprKind::StrLit(_)
            | ExprKind::HexLit(_)
            | ExprKind::BitLit(_)
            | ExprKind::Placeholder(_)
            | ExprKind::UserVar(_)
            | ExprKind::DefaultVal => return Some(()),
            _ if !reads_user_vars(value) => {
                take(value);
                return Some(());
            }
            ExprKind::ScalarSubquery(_)
            | ExprKind::Exists { .. }
            | ExprKind::InSubquery { .. }
            | ExprKind::QuantifiedSubquery { .. } => {
                let is_name = |e: &Expr<'_>| matches!(e.kind, ExprKind::Column { .. });
                return self
                    .each_outer_name(value, &mut |name, _| {
                        if is_name(name) {
                            take(name);
                        }
                        Ok(())
                    })
                    .ok();
            }
            ExprKind::Aggregate { .. }
            | ExprKind::GroupConcat { .. }
            | ExprKind::Window { .. }
            | ExprKind::MatchAgainst { .. } => return None,
            _ => {}
        }
        value
            .for_each_child_mut(&mut |child| self.take_given(child, params, given).ok_or(()))
            .ok()
    }
}

/// Gives the parameters that are times the number of fraction digits that they had in the query.
fn type_times(value: &mut Expr<'static>, first: usize, columns: &[ColumnMeta]) {
    let column = match value.kind {
        ExprKind::Placeholder(index) => index.checked_sub(first).and_then(|i| columns.get(i)),
        _ => None,
    };
    let target = column.and_then(|column| match column.col_type {
        ColumnType::Time => Some(CastType::Time(column.decimals)),
        ColumnType::DateTime | ColumnType::Timestamp => Some(CastType::DateTime(column.decimals)),
        _ => None,
    });
    match target {
        Some(target) => {
            let expr = Box::new(value.clone());
            value.kind = ExprKind::Cast { expr, target };
        }
        None => {
            let _ = value.for_each_child_mut::<()>(&mut |child| {
                type_times(child, first, columns);
                Ok(())
            });
        }
    }
}

impl Session {
    /// Runs the query of an `INSERT` into `targets`, but leaves the values that read user
    /// variables for later.
    pub(super) fn query_new_rows<'s, 'a>(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
        schema: &TableSchema,
        targets: &[usize],
        memory: &mut crate::memory::Charge,
    ) -> Result<NewRows<'s, 'a>, SqlError> {
        let split = self.split_late_values(query, params.len());
        let (query, extra) = match &split {
            Some(split) => (&split.query, split.extra),
            None => (query, 0),
        };
        let QueryOutput::Rows { columns, mut rows } =
            self.read_and_lock(|sess| sess.exec_latest_query_body(query, params))?
        else {
            unreachable!("QueryBody always returns Rows");
        };
        let width = columns.len() - extra;
        if width != targets.len() {
            return Err(SqlError::column_count_mismatch(1));
        }
        assign_query_rows(&mut rows, &columns[..width], query, schema, targets);
        memory.rows(&rows)?;
        let rows = rows.into_iter();
        let Some(split) = split else {
            return Ok(NewRows::Given(rows));
        };
        let values = (split.values.into_iter())
            .map(|(place, mut value)| {
                type_times(&mut value, params.len(), &columns[width..]);
                match place {
                    Place::FromStart(index) => (index, value),
                    Place::FromEnd(from_end) => (width - from_end, value),
                }
            })
            .collect();
        let late = LateValues {
            values,
            params: params.to_vec(),
            width,
        };
        Ok(NewRows::Late(rows, late))
    }

    /// Finds mistakes in a `VALUES` list that do not depend on the values.
    pub(super) fn check_new_rows(
        &mut self,
        rows: &[Vec<Expr<'_>>],
        schema: &TableSchema,
        targets: &[usize],
        params: &[Value],
    ) -> Result<(), SqlError> {
        if let Some(at) = rows.iter().position(|row| row.len() != targets.len()) {
            return Err(SqlError::column_count_mismatch(at + 1));
        }
        for row in rows {
            for (&column, value) in targets.iter().zip(row) {
                let column = &schema.columns[column];
                if column.is_generated() && !matches!(value.kind, ExprKind::DefaultVal) {
                    let span = Some(value.span);
                    return Err(SqlError::generated_col_value_not_allowed(
                        &column.name,
                        &schema.name,
                        span,
                    ));
                }
            }
        }
        for value in rows.iter().flatten() {
            if expr_has_subquery(value) {
                let needs = self.expr_virtual_schema_needs(value);
                self.with_latest_store(needs, |store, ctx| {
                    validate_dml_set_subquery(store, value, schema, None, ctx, params)
                })?;
            } else {
                new_rows::check_names(schema, value, self.make_eval_ctx(), params)?;
            }
        }
        Ok(())
    }

    /// The next row, with values for the columns `targets`. `row_num` is its number in errors.
    pub(super) fn next_new_row(
        &mut self,
        rows: &mut NewRows<'_, '_>,
        schema: &TableSchema,
        targets: &[usize],
        params: &[Value],
        row_num: usize,
        keeps_nulls: bool,
    ) -> Result<Option<Vec<Value>>, SqlError> {
        let bound;
        let exprs = match rows {
            NewRows::Given(rows) => return Ok(rows.next()),
            NewRows::Late(rows, late) => {
                let Some(mut row) = rows.next() else {
                    return Ok(None);
                };
                late.params.truncate(params.len());
                late.params.extend(row.drain(late.width..));
                for (index, value) in &late.values {
                    let as_text = stores_times_as_text(&schema.columns[targets[*index]]);
                    row[*index] = if expr_has_subquery(value) {
                        self.read_and_lock(|sess| {
                            sess.eval_expr_standalone(value, &late.params, "field list", as_text)
                        })?
                    } else {
                        self.eval_expr_standalone(value, &late.params, "field list", as_text)?
                    };
                }
                return Ok(Some(row));
            }
            NewRows::Values(rows, target) => match rows.next() {
                Some(exprs) if exprs.iter().any(expr_has_subquery) => {
                    bound = self.bind_row(target.as_ref(), exprs, row_num, params)?;
                    &bound
                }
                Some(exprs) => exprs.as_slice(),
                None => return Ok(None),
            },
        };
        if dml_syntax::row_reads_columns(schema, targets, exprs) {
            let _kept = keeps_nulls.then(|| self.config.functions.keep_nulls());
            let ctx = self.make_eval_ctx();
            let row = dml_syntax::eval_row_reading_columns(
                schema, targets, exprs, row_num, ctx, params, None,
            )?;
            return Ok(Some(row.into_iter().map(eval_val_to_value).collect()));
        }
        let mut row = Vec::with_capacity(exprs.len());
        for (&target, expr) in targets.iter().zip(exprs) {
            let column = &schema.columns[target];
            row.push(if column.is_generated() {
                Value::Null
            } else if matches!(expr.kind, ExprKind::DefaultVal) {
                let ctx = self.make_eval_ctx();
                eval_val_to_value(resolve_insert_default_eval_value(schema, target, &[], ctx)?)
            } else {
                let as_text = stores_times_as_text(column);
                self.eval_expr_standalone(expr, params, "field list", as_text)?
            });
        }
        Ok(Some(row))
    }
}
