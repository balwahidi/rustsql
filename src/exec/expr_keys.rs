//! Conditions on the expressions of functional index parts, such as `UPPER(name) = 'X'` for
//! `KEY ((UPPER(name)))`, and the order of such an index.

use std::collections::HashMap;

use super::stored_exprs::{self, parsed};
use super::*;

/// The conditions on the expression of an index part, by the positions of the index and the part.
pub(super) type Preds = HashMap<(usize, usize), Vec<ColPred>>;

/// An index part that holds the values of an expression.
struct Part {
    /// The positions of the index and of the part in it.
    at: (usize, usize),
    /// See [`canonical_expr_key`].
    key: String,
    col_type: ColumnType,
    collation: Collation,
    /// The keys are times, but next to a number the expression can be a `DATE`, which is another
    /// number (see [`choices`]).
    depends_on_use: bool,
}

impl Part {
    fn new(schema: &TableSchema, at: (usize, usize), ctx: EvalCtx<'_>) -> Option<Self> {
        let IndexKeyPart::Expr {
            expr_sql,
            inferred_type,
            collation,
        } = schema.indexes[at.0].key_parts.get(at.1)?
        else {
            return None;
        };
        let expr = parsed(expr_sql).ok()?;
        if compares_differently(&expr, schema, ctx) {
            return None;
        }
        Some(Self {
            at,
            key: canonical_expr_key(&expr, &schema.name)?,
            col_type: *inferred_type,
            collation: *collation,
            depends_on_use: *inferred_type == ColumnType::DateTime && {
                let scope = stored_exprs::row_scope(None, schema, None);
                choices::depends_on_use(&expr, Some(&scope), None, ctx, &[])
            },
        })
    }

    /// Whether the index orders its keys as a comparison of `expr` with the constants does.
    fn orders_like(
        &self,
        expr: &Expr<'_>,
        constants: &[&Expr<'_>],
        scope: &QueryScope,
        ctx: EvalCtx<'_>,
    ) -> bool {
        if !self.col_type.is_text_like() {
            return true;
        }
        let compared = infer_expr_collation(expr, Some(scope), None, ctx).and_then(|first| {
            constants.iter().try_fold(first, |collation, constant| {
                let of_constant = infer_expr_collation(constant, None, None, ctx)?;
                resolve_binary_collation(collation, of_constant, Some(constant.span))
            })
        });
        compared.is_ok_and(|found| found.collation == self.collation)
    }

    /// The key that stands for `constant`, for an equality or a range.
    fn bound(
        &self,
        constant: &Expr<'_>,
        is_equality: bool,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<BoundConst, SqlError> {
        let context = "where clause";
        let value = eval_expr_inner(constant, None, EvalSource::None, None, ctx, params, context)?;
        // Next to a string a time that is no column is a string.
        if self.col_type == ColumnType::Time
            && let Some(text) = convert::string_of(&value)
            && !matches!(constant.kind, ExprKind::Placeholder(_))
        {
            return Ok(match parse_time_str(&text) {
                Ok(time) if is_equality && format_time(time) == text => {
                    BoundConst::Exact(Value::Time(time))
                }
                _ => BoundConst::NonIndexable,
            });
        }
        if self.depends_on_use && convert::is_plain_number(&value) {
            return Ok(BoundConst::NonIndexable);
        }
        let bound = classify_bound_const(self.col_type, &value, ctx, constant.span)?;
        // Next to a number it is the number that its digits spell, so that 240101 is no date.
        let time = match bound {
            BoundConst::Exact(Value::Date(days)) => EvalValue::Date(days),
            BoundConst::Exact(Value::DateTime(us)) => EvalValue::DateTime(us),
            BoundConst::Exact(Value::Time(us)) => EvalValue::Time(us),
            _ => return Ok(bound),
        };
        let is_other = convert::is_plain_number(&value)
            && convert::numbers(&convert::temporal_number(&time), &value) != Some(Ordering::Equal);
        Ok(if is_other {
            BoundConst::NonIndexable
        } else {
            bound
        })
    }

    /// The keys that stand for the bounds of a `BETWEEN`. If one of them is a number, the other one
    /// and the expression are numbers as well, and no date.
    fn bounds(
        &self,
        [low, high]: [&Expr<'_>; 2],
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<[BoundConst; 2], SqlError> {
        let value = |constant| {
            let context = "where clause";
            eval_expr_inner(constant, None, EvalSource::None, None, ctx, params, context)
        };
        let values = [value(low)?, value(high)?];
        let is_other = |v| !matches!(v, &EvalValue::Null) && !convert::is_plain_number(v);
        let is_number = !self.col_type.is_text_like() && !scan::is_temporal_type(self.col_type);
        if !is_number && values.iter().any(convert::is_plain_number) && values.iter().any(is_other)
        {
            return Ok([BoundConst::NonIndexable, BoundConst::NonIndexable]);
        }
        Ok([
            self.bound(low, false, ctx, params)?,
            self.bound(high, false, ctx, params)?,
        ])
    }
}

/// What a condition asks of an expression.
#[derive(Clone, Copy)]
enum Test<'e> {
    IsNull { negated: bool },
    Compare(BinaryOp, &'e Expr<'e>),
    Between(&'e Expr<'e>, &'e Expr<'e>),
    In(&'e [Expr<'e>]),
}

/// The expression that a condition compares with constants, which is not a bare column.
fn tested<'e>(
    condition: &'e Expr<'e>,
    is_tested: impl Fn(&Expr<'_>) -> bool,
    is_constant: impl Fn(&Expr<'_>) -> bool,
) -> Option<(&'e Expr<'e>, Test<'e>)> {
    let is_tested = |e: &Expr<'_>| !matches!(e.kind, ExprKind::Column { .. }) && is_tested(e);
    let (expr, test) = match &condition.kind {
        ExprKind::IsNull { expr, negated } => (&**expr, Test::IsNull { negated: *negated }),
        ExprKind::Between {
            expr,
            low,
            high,
            negated: false,
        } if is_constant(low) && is_constant(high) => (&**expr, Test::Between(low, high)),
        ExprKind::InList {
            expr,
            list,
            negated: false,
        } if list.iter().all(&is_constant) => (&**expr, Test::In(list)),
        ExprKind::Binary {
            op: op @ (BinaryOp::Eq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq),
            left,
            right,
        } => {
            if is_tested(left) && is_constant(right) {
                (&**left, Test::Compare(*op, right))
            } else if is_constant(left) {
                (&**right, Test::Compare(flip_cmp(*op), left))
            } else {
                return None;
            }
        }
        _ => return None,
    };
    is_tested(expr).then_some((expr, test))
}

/// The conditions among the `terms` of a `WHERE` that an index on an expression can look up.
pub(super) fn conditions(
    terms: &[&Expr<'_>],
    scope: &QueryScope,
    table: usize,
    varies: impl Fn(&Expr<'_>) -> bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Preds, SqlError> {
    let schema = &scope.tables[table].schema;
    let mut preds = Preds::new();
    let mut parts: Option<Vec<Part>> = None;
    for term in terms {
        let found = tested(
            term,
            |e| expr_references_only_table(e, scope, table),
            |e| !varies(e),
        );
        let Some((expr, test)) = found else {
            continue;
        };
        let Some(key) = canonical_expr_key(expr, &schema.name) else {
            continue;
        };
        let parts = parts.get_or_insert_with(|| {
            let indexes = schema.indexes.iter().enumerate();
            indexes
                .flat_map(|(i, index)| (0..index.key_parts.len()).map(move |part| (i, part)))
                .filter_map(|at| Part::new(schema, at, ctx))
                .collect()
        });
        // Two indexes on the same expression can have different collations.
        for part in parts.iter().filter(|part| part.key == key) {
            let mut found = Vec::new();
            match test {
                Test::IsNull { negated: true } => found.push(ColPred::IsNotNull),
                Test::IsNull { negated: false } => found.push(ColPred::IsNull),
                Test::Compare(op, constant) => {
                    if part.orders_like(expr, &[constant], scope, ctx) {
                        let bound = part.bound(constant, op == BinaryOp::Eq, ctx, params)?;
                        push_cmp_pred(&mut found, op, bound);
                    }
                }
                Test::Between(low, high) => {
                    if part.orders_like(expr, &[low, high], scope, ctx) {
                        let [low, high] = part.bounds([low, high], ctx, params)?;
                        push_cmp_pred(&mut found, BinaryOp::GtEq, low);
                        push_cmp_pred(&mut found, BinaryOp::LtEq, high);
                    }
                }
                Test::In(list) => {
                    if (list.iter()).all(|item| part.orders_like(expr, &[item], scope, ctx)) {
                        found.extend(one_of(part, list, ctx, params)?);
                    }
                }
            }
            if !found.is_empty() {
                preds.entry(part.at).or_default().append(&mut found);
            }
        }
    }
    Ok(preds)
}

fn one_of(
    part: &Part,
    list: &[Expr<'_>],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<ColPred>, SqlError> {
    let mut values = Vec::new();
    for item in list {
        match part.bound(item, true, ctx, params)? {
            BoundConst::Exact(value) => values.push(value),
            BoundConst::Null | BoundConst::BelowMin | BoundConst::AboveMax => {}
            BoundConst::NonIndexable => return Ok(None),
        }
    }
    let compare = |a: &Value, b: &Value| sql_cmp_values_with_collation(a, b, part.collation);
    values.sort_by(compare);
    values.dedup_by(|a, b| compare(a, b) == Ordering::Equal);
    Ok(Some(match values.len() {
        0 => ColPred::Impossible,
        1 => ColPred::Eq(values.remove(0)),
        _ => ColPred::In(values),
    }))
}

/// Whether the rows that a range of an index on an expression gives are those of the whole `WHERE`,
/// in the order that `order_by` asks for.
pub(super) fn gives_order(
    bt: &BoundTable,
    index: usize,
    where_expr: Option<&Expr<'_>>,
    order_by: &[crate::ast::OrderByItem<'_>],
    scope: &QueryScope,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let [item] = order_by else {
        return Ok(false);
    };
    let is_key = |part: &Part, expr: &Expr<'_>| {
        canonical_expr_key(expr, &bt.schema.name).as_deref() == Some(part.key.as_str())
    };
    let Some(part) = Part::new(&bt.schema, (index, 0), ctx).filter(|part| {
        item.direction == SortDirection::Asc
            && is_key(part, &item.expr)
            && part.orders_like(&item.expr, &[], scope, ctx)
    }) else {
        return Ok(false);
    };
    let mut terms = Vec::new();
    if let Some(condition) = where_expr {
        flatten_and_terms(condition, &mut terms);
    }
    for term in terms {
        let Some((expr, test)) = tested(term, |e| is_key(&part, e), |e| !expr_has_any_column(e))
        else {
            return Ok(false);
        };
        let (constants, is_equality): (Vec<&Expr<'_>>, bool) = match test {
            Test::IsNull { .. } => continue,
            Test::Compare(op, constant) => (vec![constant], op == BinaryOp::Eq),
            Test::Between(low, high) => (vec![low, high], false),
            Test::In(list) => (list.iter().collect(), true),
        };
        let orders = match test {
            Test::In(list) => (list.iter()).all(|item| part.orders_like(expr, &[item], scope, ctx)),
            _ => part.orders_like(expr, &constants, scope, ctx),
        };
        if !orders {
            return Ok(false);
        }
        if !(constants.iter()).all(|constant| expr_is_deterministic_const(constant)) {
            return Ok(false);
        }
        let bounds = match test {
            Test::Between(low, high) => part.bounds([low, high], ctx, params)?.into(),
            _ => (constants.iter())
                .map(|constant| part.bound(constant, is_equality, ctx, params))
                .collect::<Result<Vec<_>, _>>()?,
        };
        let is_bound = |bound: &BoundConst| match bound {
            BoundConst::NonIndexable => false,
            BoundConst::Exact(value) => {
                text_key::can_bound(part.col_type, part.collation, value, None)
            }
            _ => true,
        };
        if !bounds.iter().all(is_bound) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the expression of an index compares texts in the collation of the connection, and this
/// session has another one than the keys were computed with, as in `KEY ((HEX(i) = 'ab'))`.
fn compares_differently(expr: &Expr<'_>, schema: &TableSchema, ctx: EvalCtx<'_>) -> bool {
    let config = stored_exprs::config();
    let keys = stored_exprs::context(&config);
    connection_collation(ctx) != connection_collation(keys)
        && differs(
            expr,
            &stored_exprs::row_scope(None, schema, None),
            ctx,
            keys,
        )
}

fn differs(expr: &Expr<'_>, scope: &QueryScope, ctx: EvalCtx<'_>, keys: EvalCtx<'_>) -> bool {
    let compared: Vec<&Expr<'_>> = match &expr.kind {
        ExprKind::Binary {
            op:
                BinaryOp::Eq
                | BinaryOp::NullSafeEq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq,
            left,
            right,
        } => vec![left, right],
        ExprKind::Like { expr, pattern, .. } | ExprKind::Regexp { expr, pattern, .. } => {
            vec![expr, pattern]
        }
        ExprKind::Between {
            expr, low, high, ..
        } => vec![expr, low, high],
        ExprKind::InList { expr, list, .. } => std::iter::once(&**expr).chain(list).collect(),
        ExprKind::Case {
            operand: Some(operand),
            when_clauses,
            ..
        } => std::iter::once(&**operand)
            .chain(when_clauses.iter().map(|(when, _)| when))
            .collect(),
        ExprKind::FuncCall { name, args }
            if COMPARING_FUNCTIONS
                .iter()
                .any(|function| name.eq_ignore_ascii_case(function)) =>
        {
            args.iter().collect()
        }
        _ => Vec::new(),
    };
    let collation = |ctx: EvalCtx<'_>| {
        let mut all = DerivedCollation::ignorable();
        for operand in &compared {
            let found = infer_expr_collation(operand, Some(scope), None, ctx).ok()?;
            all = resolve_binary_collation(all, found, None).ok()?;
        }
        Some(all.collation)
    };
    if !compared.is_empty() && collation(ctx) != collation(keys) {
        return true;
    }
    let mut found = false;
    scan::for_each_operand(expr, &mut |e| found = found || differs(e, scope, ctx, keys));
    found
}

/// The functions whose result depends on which texts are equal.
const COMPARING_FUNCTIONS: [&str; 14] = [
    "FIELD",
    "FIND_IN_SET",
    "GREATEST",
    "INSTR",
    "LEAST",
    "LOCATE",
    "NULLIF",
    "POSITION",
    "REGEXP_INSTR",
    "REGEXP_LIKE",
    "REGEXP_REPLACE",
    "REGEXP_SUBSTR",
    "REPLACE",
    "STRCMP",
];
