//! The rows of an `INSERT` that fires triggers. As in MySQL, a row is computed after the triggers of
//! the rows before it have run, so its values follow the user variables that these set.

use super::*;
use crate::exec::{
    any_part, eval_dml_set_subquery, expr_any, expr_has_user_var_assign, has_part,
    numbered_columns, validate_dml_set_subquery,
};
use buffered_rows::Buffering;
use dml_syntax::RowTarget;

/// New rows that are still to be computed.
pub(super) enum NewRows<'s, 'a> {
    /// Nothing in them can change any more.
    Given(std::vec::IntoIter<Vec<Value>>),
    /// The rows of a `VALUES` list, and their table if some have subqueries.
    Values(std::slice::Iter<'s, Vec<Expr<'a>>>, Option<RowTarget>),
    /// The rows of a query, and values that are computed from them.
    Late(std::vec::IntoIter<Vec<Value>>, LateValues),
    /// The rows of a query that the foreign keys can change before it is their turn.
    Live(live_reads::LiveRows),
}

/// Values of a select list that read user variables.
pub(super) struct LateValues {
    /// Assignments of the conditions, which run again for each row before its values.
    replayed: Vec<Expr<'static>>,
    /// The position of each of them in a row, and how it is made.
    values: Vec<(usize, LateValue)>,
    /// The columns of the query after those that the table gets.
    given: TableSchema,
    /// How many columns the table gets.
    width: usize,
}

/// How a value of a row is made when the row is stored. What an expression takes from the row of
/// the query is a column of [`LateValues::given`].
enum LateValue {
    /// It is computed then.
    Computed(Expr<'static>),
    /// It is computed for the first row and is the same for the others.
    Once(Expr<'static>, Option<Value>),
    /// The query has computed it, and the variable with this name is assigned it again.
    Reassigned(String),
}

impl LateValue {
    fn expr(&self) -> Option<&Expr<'static>> {
        match self {
            Self::Computed(expr) | Self::Once(expr, _) => Some(expr),
            Self::Reassigned(_) => None,
        }
    }
}

impl NewRows<'_, '_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Given(rows) | Self::Late(rows, _) => rows.len(),
            Self::Values(rows, _) => rows.len(),
            Self::Live(rows) => rows.len(),
        }
    }
}

/// Whether a trigger can change the value of `expr`.
pub(super) fn reads_user_vars(expr: &Expr<'_>) -> bool {
    has_part(expr, &buffered_rows::is_user_var)
}

/// A name that no statement can write: of the columns that a query gets for the late values, and of
/// the table that they are for these.
const GIVEN: &str = "\0";

/// The name of the column in the place of the late value with this number.
fn late_column(number: usize) -> String {
    format!("{GIVEN}{number}")
}

fn ident(name: Cow<'static, str>, span: Span) -> Ident<'static> {
    Ident {
        name,
        quoted: true,
        span,
    }
}

/// The column of [`GIVEN`] with this number.
fn given_column(number: usize, span: Span) -> Expr<'static> {
    let kind = ExprKind::Column {
        schema: None,
        table: Some(ident(Cow::Borrowed(GIVEN), span)),
        column: ident(Cow::Owned(number.to_string()), span),
    };
    Expr { kind, span }
}

/// A query without the values of its select list that read user variables.
struct Split {
    query: QueryBody<'static>,
    /// The values. In their places are columns with the names [`late_column`] gives.
    values: Vec<LateValue>,
    /// See [`LateValues::replayed`].
    replayed: Vec<Expr<'static>>,
    /// How many columns at the end of the select list are for these.
    extra: usize,
}

impl Split {
    /// Finds a position in `GROUP BY` or `ORDER BY` that is none of the `width` columns that the
    /// statement has.
    fn check_positions(&self, width: usize) -> Result<(), SqlError> {
        let QueryBody::Select(select) = &self.query else {
            return Ok(());
        };
        let group = select.group_by.iter().map(|expr| (expr, "group statement"));
        let order = (select.order_by.iter()).map(|item| (&item.expr, "order clause"));
        for (expr, clause) in group.chain(order) {
            if let Some(position) = expr.positional_literal()
                && position > width as u64
            {
                let name = position.to_string();
                return Err(SqlError::unknown_column(&name, clause, Some(expr.span)));
            }
        }
        Ok(())
    }
}

impl Session {
    /// Takes the values that follow the user variables of the triggers out of a select list. `None`
    /// if there are none: MySQL computes some with the rows of the query, see [`buffered_rows`]. The
    /// table gets `width` columns.
    fn split_late_values(
        &self,
        query: &QueryBody<'_>,
        reads_target: bool,
        width: usize,
    ) -> Option<Split> {
        let QueryBody::Select(select) = query else {
            return None;
        };
        let merged = var_rows::merge_derived(select);
        let query = match &merged {
            Some(select) => &QueryBody::Select(Box::new(select.clone())),
            None => query,
        };
        let select: &SelectStmt<'_> = merged.as_ref().map_or(select, |merged| merged);
        let reads_vars = |item: &SelectProjectionItem<'_>| matches!(item, SelectProjectionItem::Expr { expr, .. } if reads_user_vars(expr));
        let mut replayed = var_rows::assignments_of_conditions(select);
        if select.json_table.is_some()
            || replayed.is_empty() && !select.projection.iter().any(reads_vars)
        {
            return None;
        }
        let buffering = self.buffering(query, reads_target)?;
        if !self.reads_row_by_row(select, &buffering) {
            replayed.clear();
        }
        // A variable that is assigned again with the value of the temporary table.
        let is_reassigned = |expr: &Expr<'_>| {
            buffering.reassigns
                && matches!(expr.kind, ExprKind::AssignUserVar { .. })
                && !any_part(expr, &|part| {
                    matches!(
                        part.kind,
                        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
                    )
                })
        };
        let is_late = |item: &SelectProjectionItem<'_>| {
            matches!(item, SelectProjectionItem::Expr { expr, .. }
            if reads_user_vars(expr) && (is_reassigned(expr) || self.assigns_once(expr, &buffering)
                || !buffering.reads_vars_once(expr, self) && !self.is_buffered(expr, &buffering)))
        };
        let is_star =
            |item: &SelectProjectionItem<'_>| !matches!(item, SelectProjectionItem::Expr { .. });
        let mut select = select.clone().into_owned();
        let count = select.projection.len();
        let first_star = select.projection.iter().position(is_star).unwrap_or(count);
        let last_star = select.projection.iter().rposition(is_star);
        // The number of the column in the result, if it does not depend on how many a `*` gives. A
        // query with more or fewer columns than the table gets fails.
        let position = |index: usize| match last_star {
            _ if index < first_star => Some(index + 1),
            Some(star) if index > star => (width + index + 1).checked_sub(count),
            _ => None,
        };
        let has_positions = (select.group_by.iter())
            .chain(select.order_by.iter().map(|item| &item.expr))
            .any(|e| (e.positional_literal()).is_some_and(|n| n > first_star as u64));
        let mut given = Vec::new();
        let mut values = Vec::new();
        for index in 0..count {
            if !is_late(&select.projection[index]) {
                continue;
            }
            let position = position(index);
            if has_positions && position.is_none() {
                return None;
            }
            let SelectProjectionItem::Expr {
                expr,
                alias,
                raw_text,
            } = &mut select.projection[index]
            else {
                return None;
            };
            let name = alias.as_ref().map_or(&*raw_text, |alias| &alias.name);
            let is_this = |e: &Expr<'_>| match &e.kind {
                ExprKind::Column {
                    table: None,
                    column,
                    ..
                } => name.eq_ignore_ascii_case(&column.name),
                _ => e
                    .positional_literal()
                    .is_some_and(|n| position.is_some_and(|p| p as u64 == n)),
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
            let number = values.len();
            let span = expr.span;
            *alias = Some(ident(Cow::Owned(late_column(number)), span));
            if let ExprKind::AssignUserVar { name, .. } = &expr.kind
                && is_reassigned(expr)
            {
                values.push(LateValue::Reassigned(name.to_string()));
                continue;
            }
            let null = Expr {
                kind: ExprKind::NullLit,
                span,
            };
            let mut value = std::mem::replace(expr, null);
            values.push(if self.assigns_once(&value, &buffering) {
                LateValue::Once(value, None)
            } else {
                // An assignment beside an aggregate is not in the temporary table: it runs when
                // the row is taken from it.
                let is_of_group = expr_any(&value, &|kind| {
                    matches!(
                        kind,
                        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
                    )
                });
                self.take_given(&mut value, &buffering, is_of_group, &mut given);
                LateValue::Computed(value)
            });
        }
        for assignment in &mut replayed {
            if let ExprKind::AssignUserVar { value, .. } = &mut assignment.kind {
                self.take_columns(value, &mut given);
            }
        }
        if values.is_empty() && replayed.is_empty() {
            return None;
        }
        // `HAVING` finds a selected column by its table, too, so there it must not be one.
        let is_qualified =
            |e: &Expr<'_>| matches!(&e.kind, ExprKind::Column { table: Some(_), .. });
        let is_hidden = (select.having.as_ref()).is_some_and(|e| any_part(e, &is_qualified));
        let extra = given.len();
        (select.projection).extend(given.into_iter().map(|expr| {
            let span = expr.span;
            let kind = match expr.kind {
                ExprKind::Column { .. } if is_hidden => ExprKind::UnaryPos(Box::new(expr)),
                kind => kind,
            };
            SelectProjectionItem::Expr {
                expr: Expr { kind, span },
                alias: Some(ident(Cow::Borrowed(GIVEN), span)),
                raw_text: Cow::Borrowed(""),
            }
        }));
        Some(Split {
            query: QueryBody::Select(Box::new(select)),
            values,
            replayed,
            extra,
        })
    }

    /// Replaces the columns that `value` names by columns of [`GIVEN`].
    fn take_columns(&self, value: &mut Expr<'static>, given: &mut Vec<Expr<'static>>) {
        if matches!(value.kind, ExprKind::Column { .. }) {
            let column = given_column(given.len(), value.span);
            given.push(std::mem::replace(value, column));
            return;
        }
        let _ = value.for_each_child_mut::<()>(&mut |child| {
            self.take_columns(child, given);
            Ok(())
        });
    }

    /// Replaces the largest parts of `value` that are computed with the rows by columns of
    /// [`GIVEN`].
    fn take_given(
        &self,
        value: &mut Expr<'static>,
        buffering: &Buffering,
        is_of_group: bool,
        given: &mut Vec<Expr<'static>>,
    ) {
        let mut take = |part: &mut Expr<'static>| {
            let column = given_column(given.len(), part.span);
            given.push(std::mem::replace(part, column));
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
            | ExprKind::DefaultVal => return,
            // Nothing follows an aggregate or a window function row by row.
            ExprKind::Aggregate { .. }
            | ExprKind::GroupConcat { .. }
            | ExprKind::Window { .. }
            | ExprKind::MatchAgainst { .. } => return take(value),
            _ if !reads_user_vars(value)
                || !(is_of_group && expr_has_user_var_assign(value))
                    && self.is_buffered(value, buffering)
                || buffering.reads_vars_once(value, self) =>
            {
                return take(value);
            }
            ExprKind::ScalarSubquery(_)
            | ExprKind::Exists { .. }
            | ExprKind::InSubquery { .. }
            | ExprKind::QuantifiedSubquery { .. } => {
                let is_name = |e: &Expr<'_>| matches!(e.kind, ExprKind::Column { .. });
                let _ = self.each_outer_name(value, &mut |name, _| {
                    if is_name(name) {
                        take(name);
                    }
                    Ok(())
                });
                return;
            }
            _ => {}
        }
        let _ = value.for_each_child_mut::<()>(&mut |child| {
            self.take_given(child, buffering, is_of_group, given);
            Ok(())
        });
    }

    /// Runs the query of an `INSERT` into `targets`, but leaves the values for later that follow
    /// the user variables of the triggers. `reads_target` says whether the statement reads the
    /// table that it writes.
    pub(super) fn query_new_rows<'s, 'a>(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
        schema: &TableSchema,
        targets: &[usize],
        reads_target: bool,
        memory: &mut crate::memory::Charge,
    ) -> Result<NewRows<'s, 'a>, SqlError> {
        let split = self.split_late_values(query, reads_target, targets.len());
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
        if let Some(split) = &split {
            split.check_positions(width)?;
        }
        if width != targets.len() {
            return Err(SqlError::column_count_mismatch(1));
        }
        assign_query_rows(&mut rows, &columns[..width], query, schema, targets);
        memory.rows(&rows)?;
        let rows = rows.into_iter();
        let Some(split) = split else {
            return Ok(NewRows::Given(rows));
        };
        let place = |number| {
            let name = late_column(number);
            (columns.iter().position(|column| column.name == name))
                .expect("the query selects a column for each late value")
        };
        let values = (split.values.into_iter().enumerate())
            .map(|(number, value)| (place(number), value))
            .collect();
        let late = LateValues {
            replayed: split.replayed,
            values,
            given: numbered_columns(GIVEN, &columns[width..]),
            width,
        };
        let computed = late.values.iter().filter_map(|(_, value)| value.expr());
        for value in computed.chain(&late.replayed) {
            let needs = self.expr_virtual_schema_needs(value);
            self.with_latest_store(needs, |store, ctx| {
                validate_dml_set_subquery(store, value, &late.given, Some(GIVEN), ctx, params)
            })?;
        }
        Ok(NewRows::Late(rows, late))
    }

    /// The rows of the query of a `REPLACE` or upsert into `targets`, which are read one by one.
    pub(super) fn query_live_rows<'s, 'a>(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
        targets: &[usize],
    ) -> Result<NewRows<'s, 'a>, SqlError> {
        let QueryOutput::Rows { columns, .. } =
            self.read_and_lock(|sess| sess.exec_latest_query_body(query, params))?
        else {
            unreachable!("QueryBody always returns Rows");
        };
        if columns.len() != targets.len() {
            return Err(SqlError::column_count_mismatch(1));
        }
        Ok(NewRows::Live(self.live_rows(query, params)?))
    }

    /// Computes a late value for the row `given`, which is stored in `column`.
    fn eval_late_value(
        &mut self,
        value: &Expr<'_>,
        columns: &TableSchema,
        given: &[Value],
        params: &[Value],
        column: &ColumnDef,
    ) -> Result<Value, SqlError> {
        if expr_has_subquery(value) {
            let as_text = stores_times_as_text(column);
            let result = self.read_and_lock(|sess| {
                let needs = sess.expr_virtual_schema_needs(value);
                sess.with_latest_store(needs, |store, ctx| {
                    let (schema, table) = (columns, Some(GIVEN));
                    let cache = &mut DmlSubqueryCache::new();
                    eval_dml_set_subquery(
                        store, value, schema, table, given, ctx, params, cache, as_text,
                    )
                })
            })?;
            return Ok(queried_value(value, result, column));
        }
        let ctx = self.make_eval_ctx();
        let scope = single_table_scope(columns, Some(GIVEN), ctx);
        let result = eval_scoped_expr(value, &scope, given, ctx, params, "field list")?;
        let result = assigned_value(value, result, column, Some(&scope), None, ctx, params);
        Ok(eval_val_to_value(result))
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
    /// `None` for a row of a query that is gone by now.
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
            NewRows::Live(rows) => return rows.next(self, schema, targets),
            NewRows::Late(rows, late) => {
                let Some(mut row) = rows.next() else {
                    return Ok(None);
                };
                let given = row.split_off(late.width);
                let columns = &late.given;
                // MySQL makes a derived table that runs once before it computes the first row.
                for (index, value) in &mut late.values {
                    if let LateValue::Once(value, made @ None) = value {
                        let column = &schema.columns[targets[*index]];
                        *made = Some(self.eval_late_value(value, columns, &given, params, column)?);
                    }
                }
                for assignment in &late.replayed {
                    let ctx = self.make_eval_ctx();
                    let scope = single_table_scope(&late.given, Some(GIVEN), ctx);
                    eval_scoped_expr(assignment, &scope, &given, ctx, params, "field list")?;
                }
                for (index, value) in &mut late.values {
                    let column = &schema.columns[targets[*index]];
                    row[*index] = match value {
                        LateValue::Computed(value) => {
                            self.eval_late_value(value, columns, &given, params, column)?
                        }
                        LateValue::Once(_, made) => made.clone().unwrap_or(Value::Null),
                        LateValue::Reassigned(name) => {
                            let ctx = self.make_eval_ctx();
                            ctx.set_user_var(name, row[*index].clone(), None)?;
                            row[*index].clone()
                        }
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
