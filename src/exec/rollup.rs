//! `GROUP BY ... WITH ROLLUP` and `GROUPING()`.
//!
//! A rollup over `n` keys is the grouped query run `n + 1` times, each time grouping by one key
//! less. At each level the keys that were left out read as `NULL` outside aggregates. The rows
//! are then merged so that a subtotal follows the groups it adds up, and `DISTINCT`, `ORDER BY`
//! and `LIMIT` apply to the merged result.

use std::borrow::Cow;
use std::cmp::Ordering;

use super::*;

/// Span-insensitive equality: whether `a` and `b` are the same grouping expression.
pub(super) fn same_expr(a: &Expr<'_>, b: &Expr<'_>) -> bool {
    fn canonical<'a>(mut expr: Expr<'a>) -> Expr<'a> {
        expr.span = Span::new(0, 0, 1, 1);
        if let ExprKind::Column { column, table, .. } = &mut expr.kind {
            for ident in std::iter::once(column).chain(table.as_mut()) {
                ident.name = Cow::Owned(ident.name.to_ascii_lowercase());
                ident.quoted = false;
                ident.span = Span::new(0, 0, 1, 1);
            }
        }
        let Ok(()) = expr.for_each_child_mut(&mut |child| {
            let taken = std::mem::replace(
                child,
                Expr {
                    kind: ExprKind::NullLit,
                    span: Span::new(0, 0, 1, 1),
                },
            );
            *child = canonical(taken);
            Ok::<(), std::convert::Infallible>(())
        });
        expr
    }
    match (&a.kind, &b.kind) {
        // A column may be qualified in one place and not in the other.
        (
            ExprKind::Column {
                table: ta,
                column: ca,
                ..
            },
            ExprKind::Column {
                table: tb,
                column: cb,
                ..
            },
        ) => {
            ca.name.eq_ignore_ascii_case(&cb.name)
                && match (ta, tb) {
                    (Some(ta), Some(tb)) => ta.name.eq_ignore_ascii_case(&tb.name),
                    _ => true,
                }
        }
        _ => canonical(a.clone()) == canonical(b.clone()),
    }
}

/// The expression that a projection alias or position in `GROUP BY` / `ORDER BY` stands for.
fn output_index(stmt: &SelectStmt<'_>, expr: &Expr<'_>) -> Option<usize> {
    match &expr.kind {
        ExprKind::IntLit(n) => usize::try_from(*n)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .filter(|&i| i < stmt.projection.len()),
        ExprKind::Column {
            table: None,
            column,
            ..
        } => stmt.projection.iter().position(|item| {
            matches!(item, SelectProjectionItem::Expr { alias: Some(alias), .. }
                if alias.name.eq_ignore_ascii_case(&column.name))
        }),
        _ => None,
    }
}

/// The `GROUP BY` expressions, with positions and aliases replaced by what they name.
fn group_keys<'a>(stmt: &SelectStmt<'a>) -> Vec<Expr<'a>> {
    stmt.group_by
        .iter()
        .map(
            |key| match output_index(stmt, key).map(|i| &stmt.projection[i]) {
                Some(SelectProjectionItem::Expr { expr, .. }) => expr.clone(),
                _ => key.clone(),
            },
        )
        .collect()
}

/// Stands for `GROUPING()` of something that is no key, followed by the argument's number.
const NOT_A_KEY: &str = "GROUPING#";

/// The error for a call of `GROUPING` that validation finds, or `None` if `name` is another
/// function. The valid calls of a rollup are gone by then.
pub(super) fn invalid_grouping(name: &str, args: &[Expr<'_>], span: Span) -> Option<SqlError> {
    let error = |errno, message: String| {
        let category = ErrorCategory::TypeError;
        Some(SqlError::new(category, errno, "HY000", message, Some(span)))
    };
    if let Some(number) = name.strip_prefix(NOT_A_KEY) {
        let message = format!("Argument #{number} of GROUPING function is not in GROUP BY");
        return error(3602, message);
    }
    if !name.eq_ignore_ascii_case("GROUPING") {
        return None;
    }
    if args.iter().any(|a| matches!(a.kind, ExprKind::IntLit(_))) {
        return error(1210, "Incorrect arguments to GROUPING function".to_owned());
    }
    error(1111, "Invalid use of group function".to_owned())
}

/// What the clause that is rewritten can name.
#[derive(Clone, Copy)]
struct Names<'s, 'a> {
    keys: &'s [Expr<'a>],
    /// The select list, if its aliases can stand for the keys in `GROUPING()`.
    aliased: Option<&'s SelectStmt<'a>>,
}

impl<'a> Names<'_, 'a> {
    /// Which key `expr` is.
    fn key(&self, expr: &Expr<'a>) -> Option<usize> {
        self.keys.iter().position(|key| same_expr(key, expr))
    }

    /// The same for an argument of `GROUPING()`.
    fn key_or_alias(&self, expr: &Expr<'a>) -> Option<usize> {
        let by_alias = || {
            let stmt = self.aliased?;
            match (&expr.kind, &stmt.projection[output_index(stmt, expr)?]) {
                (ExprKind::Column { .. }, SelectProjectionItem::Expr { expr, .. }) => {
                    self.key(expr)
                }
                _ => None,
            }
        };
        self.key(expr).or_else(by_alias)
    }
}

/// Rewrites `expr` for the level at which `rolled` keys are left out.
fn rewrite<'a>(expr: &mut Expr<'a>, names: Names<'_, 'a>, rolled: usize) -> Result<(), SqlError> {
    let is_rolled = |key: usize| key >= names.keys.len() - rolled;
    match &mut expr.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => return Ok(()),
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("GROUPING") => {
            if args.iter().any(|a| matches!(a.kind, ExprKind::IntLit(_))) {
                // Validation reports it.
                return Ok(());
            }
            if args.is_empty() || args.len() > 63 {
                return Err(SqlError::syntax(
                    "Incorrect parameter count in the call to native function 'GROUPING'",
                    Some(expr.span),
                ));
            }
            let mut bits = 0i128;
            for i in 0..args.len() {
                let Some(key) = names.key_or_alias(&args[i]) else {
                    // It may not be a column at all, so validation gets to see it.
                    *args = vec![args.swap_remove(i)];
                    *name = Cow::Owned(format!("{NOT_A_KEY}{}", i + 1));
                    return Ok(());
                };
                bits = (bits << 1) | i128::from(is_rolled(key));
            }
            expr.kind = ExprKind::IntLit(bits);
            return Ok(());
        }
        _ => {}
    }
    match names.key(expr).map(is_rolled) {
        Some(true) => {
            expr.kind = ExprKind::NullLit;
            Ok(())
        }
        // `-a` keeps its value at a level that groups by it and leaves out `a`.
        Some(false) => Ok(()),
        None => expr.for_each_child_mut(&mut |child| rewrite(child, names, rolled)),
    }
}

/// Replaces the parts of `expr` that need the grouped rows by columns of a derived table, whose
/// select list `columns` becomes.
fn lift<'a>(expr: &mut Expr<'a>, columns: &mut Vec<Expr<'a>>) {
    if expr_has_window(expr) {
        let Ok(()) = expr.for_each_child_mut(&mut |child| {
            lift(child, columns);
            Ok::<(), std::convert::Infallible>(())
        });
        return;
    }
    let needs_rows = scan::expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Column { .. }
                | ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
        ) || matches!(kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("GROUPING"))
    });
    // The offset of `LAG` and the like have to stay constants.
    if !needs_rows {
        return;
    }
    let known = columns.iter().position(|column| same_expr(column, expr));
    let at = known.unwrap_or_else(|| {
        columns.push(expr.clone());
        columns.len() - 1
    });
    expr.kind = ExprKind::Column {
        schema: None,
        table: Some(ident(ROLLED, expr.span)),
        column: ident(at.to_string(), expr.span),
    };
}

/// The name of the derived table of [`below_windows`].
const ROLLED: &str = "rollup";

fn ident<'a>(name: impl Into<Cow<'a, str>>, span: Span) -> Ident<'a> {
    Ident {
        name: name.into(),
        quoted: true,
        span,
    }
}

/// `stmt` with the rollup in a derived table, if window functions work on its rows.
pub(super) fn below_windows<'a>(
    stmt: &SelectStmt<'a>,
    is_correlated: bool,
) -> Result<Option<SelectStmt<'a>>, SqlError> {
    let selects_window = stmt.projection.iter().any(
        |item| matches!(item, SelectProjectionItem::Expr { expr, .. } if expr_has_window(expr)),
    );
    if !selects_window && !stmt.order_by.iter().any(|o| expr_has_window(&o.expr)) {
        return Ok(None);
    }
    check_positions(stmt)?;
    let keys = group_keys(stmt);
    let mut columns = Vec::new();
    let mut query = stmt.clone();
    for item in &mut query.projection {
        let SelectProjectionItem::Expr {
            expr,
            alias,
            raw_text,
        } = item
        else {
            continue;
        };
        let span = expr.span;
        let name = match &expr.kind {
            ExprKind::Column { column, .. } => column.name.clone(),
            _ => raw_text.clone(),
        };
        lift(expr, &mut columns);
        if alias.is_none() && !expr_has_window(expr) {
            *alias = Some(ident(name, span));
        }
    }
    for order in &mut query.order_by {
        if output_index(stmt, &order.expr).is_none() {
            lift(&mut order.expr, &mut columns);
        }
    }
    let mut having = stmt.having.clone();
    if let Some(having) = &mut having {
        name_items(having, stmt, &keys)?;
    }
    let span = stmt.group_by[0].span;
    if columns.is_empty() {
        columns.push(Expr {
            kind: ExprKind::IntLit(1),
            span,
        });
    }
    let rolled = SelectStmt {
        projection: (0..)
            .zip(columns)
            .map(|(at, expr): (usize, _)| SelectProjectionItem::Expr {
                alias: Some(ident(at.to_string(), expr.span)),
                expr,
                raw_text: Cow::Borrowed(""),
            })
            .collect(),
        ctes: Vec::new(),
        distinct: false,
        group_by: keys,
        having,
        order_by: Vec::new(),
        limit: None,
        lock: None,
        statement_time: None,
        lock_of: Vec::new(),
        into: Vec::new(),
        outfile: None,
        calc_found_rows: false,
        buffer_result: false,
        ..stmt.clone()
    };
    Ok(Some(SelectStmt {
        from: Some(TableRef {
            source: TableSource::Derived(Box::new(QueryBody::Select(Box::new(rolled)))),
            alias: Some(ident(ROLLED, span)),
            lateral: is_correlated,
            index_hints: Vec::new(),
            span,
        }),
        joins: Vec::new(),
        where_clause: None,
        group_by: Vec::new(),
        having: None,
        rollup: false,
        ..query
    }))
}

/// Replaces the aliases of select items in `HAVING` by the items.
fn name_items<'a>(
    expr: &mut Expr<'a>,
    stmt: &SelectStmt<'a>,
    keys: &[Expr<'a>],
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::Column { column, .. } if !keys.iter().any(|key| same_expr(key, expr)) => {
            let item = output_index(stmt, expr).map(|at| &stmt.projection[at]);
            if let Some(SelectProjectionItem::Expr { expr: item, .. }) = item {
                if expr_has_window(item) {
                    return Err(SqlError::alias_of_window(&column.name, Some(expr.span)));
                }
                expr.kind = item.kind.clone();
            }
            Ok(())
        }
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => Ok(()),
        _ => expr.for_each_child_mut(&mut |child| name_items(child, stmt, keys)),
    }
}

/// Error 1054 if a number in `ORDER BY` is not the position of a select item.
fn check_positions(stmt: &SelectStmt<'_>) -> Result<(), SqlError> {
    for order in &stmt.order_by {
        if let ExprKind::IntLit(position) = order.expr.kind {
            let (items, span) = (stmt.projection.len(), order.expr.span);
            let position = u64::try_from(position).unwrap_or(0);
            position_index(position, items, "order clause", span)?;
        }
    }
    Ok(())
}

/// `stmt` grouping by all but the last `rolled` keys, without what applies to the merged rows.
fn level<'a>(
    stmt: &SelectStmt<'a>,
    keys: &[Expr<'a>],
    rolled: usize,
) -> Result<SelectStmt<'a>, SqlError> {
    let mut query = stmt.clone();
    query.rollup = false;
    query.distinct = false;
    query.order_by = Vec::new();
    query.limit = None;
    query.group_by = keys[..keys.len() - rolled].to_vec();
    for item in &mut query.projection {
        if let SelectProjectionItem::Expr { expr, .. } = item {
            let names = Names {
                keys,
                aliased: None,
            };
            rewrite(expr, names, rolled)?;
        }
    }
    if let Some(having) = &mut query.having {
        let names = Names {
            keys,
            aliased: Some(stmt),
        };
        keep_keys(
            having,
            &keys[..keys.len() - rolled],
            &keys[keys.len() - rolled..],
        );
        rewrite(having, names, rolled)?;
    }
    Ok(query)
}

/// Makes aggregates of the keys in `HAVING` that a level groups by although it leaves out a column
/// in them: the column itself is not grouped there. All rows of a group have the same key.
fn keep_keys<'a>(expr: &mut Expr<'a>, kept: &[Expr<'a>], rolled: &[Expr<'a>]) {
    if matches!(
        expr.kind,
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
    ) || matches!(&expr.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("GROUPING"))
    {
        return;
    }
    if !kept.iter().any(|key| same_expr(key, expr)) {
        let Ok(()) = expr.for_each_child_mut(&mut |child| {
            keep_keys(child, kept, rolled);
            Ok::<(), std::convert::Infallible>(())
        });
        return;
    }
    let is_rolled = |part: &Expr<'a>| rolled.iter().any(|key| same_expr(key, part));
    if !has_part(expr, &is_rolled) {
        return;
    }
    let args = vec![expr.clone()];
    expr.kind = ExprKind::Aggregate {
        func: AggFunc::Min,
        distinct: false,
        args,
    };
}

/// Whether an expression has a part inside it for which `is_part` holds.
fn has_part<'a>(expr: &Expr<'a>, is_part: &impl Fn(&Expr<'a>) -> bool) -> bool {
    let mut found = false;
    let Ok(()) = expr.clone().for_each_child_mut(&mut |child| {
        found |= is_part(child) || has_part(child, is_part);
        Ok::<(), std::convert::Infallible>(())
    });
    found
}

/// Names the table of each key that is a column of `FROM`, although a select item has its name.
#[allow(clippy::too_many_arguments)]
fn qualify_keys<'a, 'b>(
    store: &QueryStore<'_>,
    stmt: Cow<'b, SelectStmt<'a>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Cow<'b, SelectStmt<'a>> {
    let is_ambiguous = |key: &Expr<'a>| {
        let ExprKind::Column {
            table: None,
            column: key,
            ..
        } = &key.kind
        else {
            return false;
        };
        stmt.projection.iter().any(|item| match item {
            SelectProjectionItem::Expr { expr, alias, .. } => match (&expr.kind, alias) {
                (ExprKind::Column { table, column, .. }, alias) => {
                    let name = alias.as_ref().unwrap_or(column);
                    name.name.eq_ignore_ascii_case(&key.name)
                        && !(table.is_none() && column.name.eq_ignore_ascii_case(&key.name))
                }
                (_, alias) => {
                    (alias.as_ref()).is_some_and(|a| a.name.eq_ignore_ascii_case(&key.name))
                }
            },
            SelectProjectionItem::Wildcard { .. } => false,
        })
    };
    let ambiguous: Vec<usize> = (0..stmt.group_by.len())
        .filter(|&i| is_ambiguous(&stmt.group_by[i]))
        .collect();
    if ambiguous.is_empty() {
        return stmt;
    }
    let mut stmt = stmt.into_owned();
    for i in ambiguous {
        let only_this = SelectStmt {
            projection: vec![SelectProjectionItem::Expr {
                expr: stmt.group_by[i].clone(),
                alias: None,
                raw_text: Cow::Borrowed(""),
            }],
            distinct: false,
            group_by: Vec::new(),
            rollup: false,
            having: None,
            order_by: Vec::new(),
            limit: None,
            ..stmt.clone()
        };
        let column = infer_select_columns(store, &only_this, ctx, params, outer, ctes, depth);
        if let (Ok(columns), ExprKind::Column { table, column, .. }) =
            (column, &mut stmt.group_by[i].kind)
            && let [found] = &*columns
            && !found.meta.table.is_empty()
        {
            *table = Some(ident(found.meta.table.clone(), column.span));
        }
    }
    Cow::Owned(stmt)
}

/// `stmt` with the columns that its `*` stand for, as they are keys that subtotals leave out,
/// and with keys that do not depend on the select list.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_names<'a, 'b>(
    store: &QueryStore<'_>,
    stmt: &'b SelectStmt<'a>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Cow<'b, SelectStmt<'a>>, SqlError> {
    let stmt = expand_wildcards(store, stmt, ctx, params, outer, ctes, depth)?;
    Ok(qualify_keys(store, stmt, ctx, params, outer, ctes, depth))
}

/// `stmt` with the columns that its `*` stand for.
fn expand_wildcards<'a, 'b>(
    store: &QueryStore<'_>,
    stmt: &'b SelectStmt<'a>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Cow<'b, SelectStmt<'a>>, SqlError> {
    let is_wildcard =
        |item: &SelectProjectionItem<'_>| matches!(item, SelectProjectionItem::Wildcard { .. });
    if !stmt.projection.iter().any(is_wildcard) {
        return Ok(Cow::Borrowed(stmt));
    }
    let mut projection = Vec::new();
    for item in &stmt.projection {
        let SelectProjectionItem::Wildcard {
            table: of, span, ..
        } = item
        else {
            projection.push(item.clone());
            continue;
        };
        let only_this = SelectStmt {
            projection: vec![item.clone()],
            distinct: false,
            group_by: Vec::new(),
            rollup: false,
            having: None,
            order_by: Vec::new(),
            limit: None,
            ..stmt.clone()
        };
        let ident = |name: String| ident(name, *span);
        let columns = infer_select_columns(store, &only_this, ctx, params, outer, ctes, depth)?;
        // A column of `USING` is not that of one table, so `*` names a table only if it has to.
        let is_unique = |name: &str| {
            let same = |column: &&TypedCol| column.meta.name.eq_ignore_ascii_case(name);
            of.is_none() && columns.iter().filter(same).count() == 1
        };
        for column in &columns {
            let ColumnMeta { name, table, .. } = column.meta.clone();
            let table = (!is_unique(&name)).then(|| ident(table));
            projection.push(SelectProjectionItem::Expr {
                raw_text: Cow::Owned(name.clone()),
                expr: Expr {
                    kind: ExprKind::Column {
                        schema: None,
                        table,
                        column: ident(name),
                    },
                    span: *span,
                },
                alias: None,
            });
        }
    }
    Ok(Cow::Owned(SelectStmt {
        projection,
        ..stmt.clone()
    }))
}

/// The statement as type checking sees it: the most detailed level.
pub(super) fn detail_level<'a>(stmt: &SelectStmt<'a>) -> Result<SelectStmt<'a>, SqlError> {
    check_positions(stmt)?;
    let keys = group_keys(stmt);
    let mut query = level(stmt, &keys, 0)?;
    query.order_by = stmt.order_by.clone();
    let names = Names {
        keys: &keys,
        aliased: Some(stmt),
    };
    for order in &mut query.order_by {
        rewrite(&mut order.expr, names, 0)?;
    }
    query.limit = stmt.limit;
    Ok(query)
}

/// Columns that show a key are `NULL` in subtotals. Those of an `ENUM` or `SET` hold only labels.
pub(super) fn mark_nullable(stmt: &SelectStmt<'_>, columns: &mut [&mut ColumnMeta]) {
    let keys = group_keys(stmt);
    for (item, column) in stmt.projection.iter().zip(columns) {
        if let SelectProjectionItem::Expr { expr, .. } = item
            && keys.iter().any(|key| same_expr(key, expr))
        {
            column.not_null = false;
            column.primary_key = false;
            column.is_enum = false;
            column.is_set = false;
        }
    }
}

struct RollupRow {
    /// The values of the keys that this row is grouped by.
    keys: Vec<Value>,
    /// The values of the `ORDER BY` expressions that are not output columns.
    order: Vec<Value>,
    row: Vec<Value>,
}

fn collation_of(column: &ColumnMeta) -> Collation {
    Collation::from_wire_id(column.collation_id).unwrap_or(Collation::Utf8mb4Bin)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<QueryRows, SqlError> {
    let outer = outer_ctx.map(OuterScope::Ctx);
    let stmt = &*resolve_names(store, stmt, ctx, params, outer.as_ref(), ctes, depth)?;
    if let Some(query) = below_windows(stmt, outer.is_some())? {
        return execute_select_inner(
            store, &query, ctx, params, outer_ctx, ctes, depth, false, None,
        );
    }
    check_positions(stmt)?;
    let keys = group_keys(stmt);
    let limit = stmt.limit.map(|l| l.resolve(params)).transpose()?;
    // Where each `ORDER BY` value comes from: an output column, or one of `computed`.
    let mut computed = Vec::new();
    let order: Vec<Result<usize, usize>> = stmt
        .order_by
        .iter()
        .map(|item| {
            output_index(stmt, &item.expr).ok_or_else(|| {
                computed.push(item.expr.clone());
                computed.len() - 1
            })
        })
        .collect();

    let mut rows: Vec<RollupRow> = Vec::new();
    let mut head: Option<QueryRows> = None;
    let mut key_collations = Vec::new();
    let mut computed_collations = Vec::new();
    // The columns and `ORDER BY` values that show a key.
    let is_key = |expr: &Expr<'_>| keys.iter().any(|key| same_expr(key, expr));
    let key_columns: Vec<usize> = (0..)
        .zip(&stmt.projection)
        .filter(|(_, item)| matches!(item, SelectProjectionItem::Expr { expr, .. } if is_key(expr)))
        .map(|(i, _)| i)
        .collect();
    let key_order: Vec<usize> = (0..)
        .zip(&computed)
        .filter(|(_, expr)| is_key(expr))
        .map(|(i, _)| i)
        .collect();
    for rolled in 0..=keys.len() {
        ctx.check_cancelled()?;
        let mut query = level(stmt, &keys, rolled)?;
        let grouped = keys.len() - rolled;
        let mut hidden = keys[..grouped].to_vec();
        for expr in &computed {
            let mut expr = expr.clone();
            let names = Names {
                keys: &keys,
                aliased: Some(stmt),
            };
            rewrite(&mut expr, names, rolled)?;
            hidden.push(expr);
        }
        let hidden_count = hidden.len();
        query
            .projection
            .extend(hidden.into_iter().map(|expr| SelectProjectionItem::Expr {
                expr,
                alias: None,
                raw_text: Cow::Borrowed(""),
            }));
        if grouped == 0 {
            // No rows means no grand total either.
            let span = Span::new(0, 0, 1, 1);
            let count = Expr {
                kind: ExprKind::Aggregate {
                    func: AggFunc::CountStar,
                    distinct: false,
                    args: Vec::new(),
                },
                span,
            };
            let zero = Expr {
                kind: ExprKind::IntLit(0),
                span,
            };
            let not_empty = Expr {
                kind: ExprKind::Binary {
                    op: BinaryOp::Gt,
                    left: Box::new(count),
                    right: Box::new(zero),
                },
                span,
            };
            query.having = Some(match query.having.take() {
                Some(having) => Expr {
                    kind: ExprKind::Binary {
                        op: BinaryOp::And,
                        left: Box::new(having),
                        right: Box::new(not_empty),
                    },
                    span,
                },
                None => not_empty,
            });
        }
        let mut out = execute_select_inner(
            store, &query, ctx, params, outer_ctx, ctes, depth, false, None,
        )?;
        let visible = out.columns.len() - hidden_count;
        if rolled == 0 {
            key_collations = out.columns[visible..visible + grouped]
                .iter()
                .map(collation_of)
                .collect();
            computed_collations = out.columns[visible + grouped..]
                .iter()
                .map(collation_of)
                .collect();
        }
        for mut row in std::mem::take(&mut out.rows) {
            let mut order = row.split_off(visible + grouped);
            let keys = row.split_off(visible);
            // `ORDER BY` compares the labels of an `ENUM` or `SET`.
            for (values, shown) in [(&mut order, &key_order), (&mut row, &key_columns)] {
                for &i in shown {
                    values[i] = label_of(std::mem::replace(&mut values[i], Value::Null));
                }
            }
            rows.push(RollupRow { keys, order, row });
        }
        if head.is_none() {
            out.columns.truncate(visible);
            out.untyped_nulls.truncate(visible);
            out.derived_collations.truncate(visible);
            head = Some(out);
        }
    }
    let mut out = head.expect("at least the detail level");
    mark_nullable(stmt, &mut out.columns.iter_mut().collect::<Vec<_>>());

    // A subtotal comes after the groups it adds up.
    rows.sort_by(|a, b| {
        for (i, &collation) in key_collations.iter().enumerate() {
            let ordering = match (a.keys.get(i), b.keys.get(i)) {
                (Some(a), Some(b)) => sql_cmp_values_with_collation(a, b, collation),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            };
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        Ordering::Equal
    });
    if !order.is_empty() {
        rows.sort_by(|a, b| {
            for (source, item) in order.iter().zip(&stmt.order_by) {
                let ordering = match *source {
                    Ok(column) => sql_cmp_values_with_collation(
                        &a.row[column],
                        &b.row[column],
                        collation_of(&out.columns[column]),
                    ),
                    Err(value) => sql_cmp_values_with_collation(
                        &a.order[value],
                        &b.order[value],
                        computed_collations[value],
                    ),
                };
                let ordering = match item.direction {
                    SortDirection::Asc => ordering,
                    SortDirection::Desc => ordering.reverse(),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            Ordering::Equal
        });
    }

    let mut merged: Vec<Vec<Value>> = rows.into_iter().map(|r| r.row).collect();
    if stmt.distinct {
        merged = distinct_rows(merged, &out.columns, ctx)?;
    }
    if let Some(limit) = limit {
        merged = merged
            .into_iter()
            .skip(limit.offset)
            .take(limit.count)
            .collect();
    }
    out.rows = merged;
    Ok(out)
}
