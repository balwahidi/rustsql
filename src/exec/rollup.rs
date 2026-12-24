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
fn same_expr(a: &Expr<'_>, b: &Expr<'_>) -> bool {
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

/// Rewrites `expr` for the level at which `rolled` keys are left out.
fn rewrite<'a>(expr: &mut Expr<'a>, keys: &[Expr<'a>], rolled: usize) -> Result<(), SqlError> {
    // Whether a key is left out, or `None` if `e` is not a key.
    let rolled_key = |e: &Expr<'a>| {
        let at = keys.iter().position(|key| same_expr(key, e))?;
        Some(at >= keys.len() - rolled)
    };
    match &expr.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => return Ok(()),
        ExprKind::Window { .. } => {
            return Err(SqlError::unsupported(
                "Window functions are not supported together with WITH ROLLUP",
                Some(expr.span),
            ));
        }
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("GROUPING") => {
            let mut bits = 0i128;
            for (i, arg) in args.iter().enumerate() {
                let Some(is_rolled) = rolled_key(arg) else {
                    return Err(SqlError::new(
                        ErrorCategory::TypeError,
                        3602,
                        "HY000",
                        format!(
                            "Argument #{} of GROUPING function is not in GROUP BY",
                            i + 1
                        ),
                        Some(arg.span),
                    ));
                };
                bits = (bits << 1) | i128::from(is_rolled);
            }
            if args.is_empty() || args.len() > 63 {
                return Err(SqlError::syntax(
                    "Incorrect parameter count in the call to native function 'GROUPING'",
                    Some(expr.span),
                ));
            }
            expr.kind = ExprKind::IntLit(bits);
            return Ok(());
        }
        _ => {}
    }
    match rolled_key(expr) {
        Some(true) => {
            expr.kind = ExprKind::NullLit;
            Ok(())
        }
        // `-a` keeps its value at a level that groups by it and leaves out `a`.
        Some(false) => Ok(()),
        None => expr.for_each_child_mut(&mut |child| rewrite(child, keys, rolled)),
    }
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
            rewrite(expr, keys, rolled)?;
        }
    }
    if let Some(having) = &mut query.having {
        rewrite(having, keys, rolled)?;
    }
    Ok(query)
}

/// `stmt` with the columns that its `*` stand for, as they are keys that subtotals leave out.
pub(super) fn expand_wildcards<'a, 'b>(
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
        let ident = |name: String| Ident {
            name: Cow::Owned(name),
            quoted: true,
            span: *span,
        };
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
    let keys = group_keys(stmt);
    let mut query = level(stmt, &keys, 0)?;
    query.order_by = stmt.order_by.clone();
    for order in &mut query.order_by {
        rewrite(&mut order.expr, &keys, 0)?;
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

/// Makes an `ENUM` or `SET` value that a rollup shows its label, which `ORDER BY` compares.
fn to_label(value: &mut Value) {
    if let Value::Enum { label, .. } | Value::Set { label, .. } = value {
        *value = Value::Text(std::mem::take(label).into());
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
    let stmt = &*expand_wildcards(store, stmt, ctx, params, outer.as_ref(), ctes, depth)?;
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
            rewrite(&mut expr, &keys, rolled)?;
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
            key_order.iter().for_each(|&i| to_label(&mut order[i]));
            key_columns.iter().for_each(|&i| to_label(&mut row[i]));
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
