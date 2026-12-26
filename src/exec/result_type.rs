//! The one result type of `CASE`, `IF`, `IFNULL` and `COALESCE`, and of `LAG` and `LEAD` with a
//! default.
//!
//! These give the value of one of their branches, converted to the type that all branches have in
//! common. Without the conversion, `COALESCE(int_column, double_column) / 3` would be a `DECIMAL`
//! or a `DOUBLE` depending on the row.

use std::borrow::Cow;

use super::*;

/// What the value of a branch becomes.
#[derive(Clone, Copy)]
pub(super) enum CommonType {
    /// All values already have the type.
    AsIs,
    Text(Collation),
    /// With at least this many fraction digits.
    Decimal(u8, Digits),
    Integer {
        unsigned: bool,
        digits: Digits,
    },
    /// A `DOUBLE`, or a `FLOAT` whose other branches are integers.
    Double {
        float: bool,
    },
    /// A `TIME` is that time of the day that begins at this moment.
    DateTime {
        today: i64,
    },
}

/// How a `DECIMAL` result is printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Digits {
    /// `COALESCE` and `IFNULL` show the fraction digits of the result type: `1.00`.
    OfType,
    /// `IF` and `CASE` show those of the branch, `1`, unless a temporary table held the value.
    OfBranch,
}

impl CommonType {
    /// Finds the type. `subq` is needed for branches with subqueries. `derive` gives the collation of a branch.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn of<'e: 'x, 'x>(
        branches: impl Iterator<Item = &'x Expr<'e>> + Clone,
        digits: Digits,
        scope: Option<&QueryScope>,
        subq: Option<(&QueryStore<'_>, Option<&CteScope>, usize)>,
        outer: Option<&OuterCtx<'_>>,
        ctx: EvalCtx<'_>,
        params: &[Value],
        derive: &mut dyn FnMut(&Expr<'_>) -> Result<DerivedCollation, SqlError>,
    ) -> Result<Self, SqlError> {
        let mut derive_branch =
            |e: &Expr<'_>| match is_no_string(e, scope, subq, outer, ctx, params) {
                true => Ok(DerivedCollation::numeric()),
                false => derive(e),
            };
        if let Some(collation) = text_result_collation(branches.clone(), &mut derive_branch)? {
            return Ok(Self::Text(collation));
        }
        let branches: Vec<&Expr<'_>> = branches.collect();
        let outer = outer.map(OuterScope::Ctx);
        let (store, ctes, depth) = match subq {
            Some((store, ctes, depth)) => (Some(store), ctes, depth),
            None => (None, None, 0),
        };
        // An error is one that evaluating the branch reports, if it is evaluated.
        let Ok((column_type, ..)) = infer_common_type(
            &branches,
            scope,
            store,
            outer.as_ref(),
            ctes,
            ctx,
            params,
            depth,
        ) else {
            return Ok(Self::AsIs);
        };
        Ok(match column_type {
            ColumnType::Decimal { scale, .. } => Self::Decimal(scale, digits),
            ColumnType::Double => Self::Double { float: false },
            ColumnType::Float => Self::Double { float: true },
            ColumnType::DateTime => Self::DateTime {
                today: convert::today(ctx),
            },
            // A number and a date have only their text in common.
            ColumnType::Varchar(_) => Self::Text(session_connection_collation(ctx)),
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob => {
                Self::Text(Collation::Binary)
            }
            ColumnType::Bit(_) if digits == Digits::OfType => Self::Integer {
                unsigned: true,
                digits,
            },
            col if col.is_integer() => Self::Integer {
                unsigned: is_unsigned_type(col),
                digits,
            },
            _ => Self::AsIs,
        })
    }

    /// The same with `text`, which gives a temporal value or that of a `ZEROFILL` column as a string.
    pub(super) fn convert_with<'a>(
        self,
        value: EvalValue<'a>,
        text: impl FnOnce(EvalValue<'a>) -> EvalValue<'a>,
    ) -> EvalValue<'a> {
        match (self, value) {
            (
                Self::Text(collation),
                v @ (EvalValue::DateTime(_)
                | EvalValue::Time(_)
                | EvalValue::Int(_)
                | EvalValue::UInt(_)),
            ) => as_text_result(text(v), collation),
            (common, v) => common.convert(v),
        }
    }

    pub(super) fn convert(self, value: EvalValue<'_>) -> EvalValue<'_> {
        if let (Self::Decimal(scale, _), EvalValue::Decimal(d)) = (self, &value)
            && d.shown_scale() >= scale
        {
            return value;
        }
        match (self, value) {
            (Self::Text(collation), value) => as_text_result(value, collation),
            // `IF` and `CASE` keep the bits of a `BIT` branch.
            (
                Self::Decimal(_, Digits::OfBranch)
                | Self::Integer {
                    digits: Digits::OfBranch,
                    ..
                },
                value @ EvalValue::Bit { .. },
            ) => value,
            (
                Self::Integer { .. } | Self::Decimal(..) | Self::Double { .. },
                EvalValue::Bit { value, .. },
            ) => self.convert(EvalValue::UInt(value)),
            // With a signed branch the result is signed, which arithmetic with it depends on.
            (
                Self::Integer {
                    unsigned: false, ..
                },
                EvalValue::UInt(n),
            ) => i64::try_from(n).map_or(EvalValue::UInt(n), |n| EvalValue::Int(n.into())),
            (Self::Integer { unsigned, .. }, EvalValue::Year(year)) => {
                if unsigned {
                    EvalValue::UInt(year.into())
                } else {
                    EvalValue::Int(year.into())
                }
            }
            (
                Self::Decimal(scale, digits),
                value @ (EvalValue::Int(_)
                | EvalValue::UInt(_)
                | EvalValue::Bool(_)
                | EvalValue::Year(_)
                | EvalValue::Decimal(_)),
            ) => match eval_as_decimal(&value) {
                Some(d) => EvalValue::Decimal(d.padded(scale, digits == Digits::OfBranch)),
                None => value,
            },
            (
                Self::Double { .. },
                value @ (EvalValue::Int(_)
                | EvalValue::UInt(_)
                | EvalValue::Bool(_)
                | EvalValue::Year(_)
                | EvalValue::Decimal(_)),
            ) => eval_as_f64(&value).map_or(value, EvalValue::Float),
            (Self::Double { float: false }, EvalValue::Float32(f)) => {
                EvalValue::Float(f64::from(f))
            }
            (Self::DateTime { .. }, EvalValue::Date(days)) => {
                EvalValue::DateTime(i64::from(days) * MICROS_PER_DAY)
            }
            (Self::DateTime { today }, EvalValue::Time(time)) => EvalValue::DateTime(today + time),
            (_, value) => value,
        }
    }
}

/// Whether a value that is a string is of the other kind, binary or not, than one of the other
/// branches, whose collations are given.
pub(super) fn is_of_another_kind(
    val: &EvalValue<'_>,
    mut others: impl Iterator<Item = Result<DerivedCollation, SqlError>>,
) -> bool {
    let is_binary = match val {
        EvalValue::Text(_) => false,
        EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) => true,
        _ => return false,
    };
    others.any(|c| {
        c.is_ok_and(|c| {
            c.coercibility < Coercibility::Numeric
                && (c.collation == Collation::Binary) != is_binary
        })
    })
}

/// Whether a branch is a literal, which is no binary string.
pub(super) fn is_plain_literal(branch: &Expr<'_>) -> bool {
    matches!(
        branch.kind,
        ExprKind::NullLit
            | ExprKind::BoolLit(_)
            | ExprKind::IntLit(_)
            | ExprKind::DecLit(_)
            | ExprKind::StrLit(_)
            | ExprKind::Placeholder(_)
    )
}

/// Whether a value may have to be converted to the result type.
pub(super) fn is_converted(val: &EvalValue<'_>) -> bool {
    is_not_text(val)
}

/// Whether a value has to be converted where the result is a string.
fn is_not_text(val: &EvalValue<'_>) -> bool {
    !matches!(
        val,
        EvalValue::Null
            | EvalValue::Text(_)
            | EvalValue::Bytes(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Json(_)
    )
}

/// Returns the collation of the strings among the `branches`, which make all results strings.
fn text_result_collation<'e: 'x, 'x>(
    branches: impl Iterator<Item = &'x Expr<'e>>,
    derive: &mut dyn FnMut(&Expr<'_>) -> Result<DerivedCollation, SqlError>,
) -> Result<Option<Collation>, SqlError> {
    let mut strings: Option<DerivedCollation> = None;
    for branch in branches {
        // Literals that are not strings need no lookup, which the interpreter repeats per row.
        // MySQL types a parameter from the other results, so it does not decide the type either.
        if matches!(
            branch.kind,
            ExprKind::NullLit
                | ExprKind::BoolLit(_)
                | ExprKind::IntLit(_)
                | ExprKind::DecLit(_)
                | ExprKind::Placeholder(_)
        ) {
            continue;
        }
        let c = derive(branch)?;
        if c.coercibility < Coercibility::Numeric {
            strings = Some(match strings {
                Some(first) => aggregate_collations(first, c, None).unwrap_or(first),
                None => c,
            });
        }
    }
    let strings = strings.filter(|c| c.coercibility.is_string());
    Ok(strings.map(|c| c.collation))
}

/// Whether a branch is a `GREATEST` or `LEAST` of dates or of integers, which is no string whatever
/// its collation says.
fn is_no_string(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    subq: Option<(&QueryStore<'_>, Option<&CteScope>, usize)>,
    outer: Option<&OuterCtx<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> bool {
    if !choices::is_extremum_call(expr) {
        return false;
    }
    let outer = outer.map(OuterScope::Ctx);
    let (store, ctes, depth) = match subq {
        Some((store, ctes, depth)) => (Some(store), ctes, depth),
        None => (None, None, 0),
    };
    let found = infer_expr_type(expr, scope, store, outer.as_ref(), ctes, ctx, params, depth);
    found.is_ok_and(|(of, _)| scan::is_temporal_type(of) || of.is_integer())
}

/// A number, date or `ENUM` / `SET` member as a string, so that it compares, sorts and groups with
/// the other results of the same expression.
fn as_text_result(val: EvalValue<'_>, collation: Collation) -> EvalValue<'_> {
    let val = match val {
        EvalValue::Text(Cow::Borrowed(s)) if collation == Collation::Binary => {
            return EvalValue::Bytes(Cow::Borrowed(s.as_bytes()));
        }
        EvalValue::Text(Cow::Owned(s)) if collation == Collation::Binary => {
            return EvalValue::Bytes(Cow::Owned(s.into_bytes()));
        }
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) if collation != Collation::Binary => {
            return match String::from_utf8(b.into_owned()) {
                Ok(s) => EvalValue::Text(Cow::Owned(s)),
                Err(err) => EvalValue::Bytes(Cow::Owned(err.into_bytes())),
            };
        }
        val => val,
    };
    if !is_not_text(&val) {
        return val;
    }
    let text = match val {
        EvalValue::Bit { value, width } => {
            return EvalValue::Bytes(Cow::Owned(bit_to_be_bytes(value, width)));
        }
        EvalValue::Bool(b) => u8::from(b).to_string(),
        EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => label.into_owned(),
        other => eval_value_to_string(&other),
    };
    if collation == Collation::Binary {
        EvalValue::Bytes(Cow::Owned(text.into_bytes()))
    } else {
        EvalValue::Text(Cow::Owned(text))
    }
}

/// Whether `chosen` is a `CASE` and all other branches are `NULL`. Its value has the common type then:
/// that of the inner `CASE`, which has converted it. Finding the type again at every level would take
/// the square of the depth, and read a view in the innermost one each time.
fn has_type_of_inner_case<'e: 'x, 'x>(
    chosen: &Expr<'_>,
    mut branches: impl Iterator<Item = &'x Expr<'e>>,
    digits: Digits,
    params: &[Value],
) -> bool {
    digits == Digits::OfBranch
        && matches!(chosen.kind, ExprKind::Case { .. })
        && branches.all(|b| {
            std::ptr::eq(&raw const b.span, &raw const chosen.span)
                || is_untyped_null_expr(b, params)
        })
}

/// Converts `val`, the value of `chosen`, to the result type of the whole expression, which gives one
/// of the `branches`.
#[allow(clippy::too_many_arguments)]
pub(super) fn as_result_type<'a, 'e: 'x, 'x>(
    val: EvalValue<'a>,
    chosen: &Expr<'_>,
    branches: impl Iterator<Item = &'x Expr<'e>> + Clone,
    digits: Digits,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: &mut Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<EvalValue<'a>, SqlError> {
    if has_type_of_inner_case(chosen, branches.clone(), digits, params) {
        return Ok(val);
    }
    if !is_converted(&val)
        && !is_of_another_kind(
            &val,
            branches
                .clone()
                .filter(|b| b.span != chosen.span && !is_plain_literal(b))
                .map(|b| operand_collation(b, scope, aliases, ctx, params, subq)),
        )
    {
        return Ok(val);
    }
    let result = common_type(branches, digits, scope, aliases, ctx, params, subq)?;
    Ok(result.convert_with(val, |v| {
        subq_string_operand(chosen, v, scope, aliases, ctx, params, subq)
    }))
}

/// The type that all `branches` have in common, whatever they contain.
pub(super) fn common_type<'e: 'x, 'x>(
    branches: impl Iterator<Item = &'x Expr<'e>> + Clone,
    digits: Digits,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: &mut Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<CommonType, SqlError> {
    let collation = text_result_collation(branches.clone(), &mut |e| {
        let known = subq.as_deref().map(|sq| (&*sq.store, sq.ctes, sq.depth));
        let outer = subq.as_deref().and_then(|sq| sq.outer);
        match is_no_string(e, scope, known, outer, ctx, params) {
            true => Ok(DerivedCollation::numeric()),
            false => operand_collation(e, scope, aliases, ctx, params, subq),
        }
    })?;
    if let Some(collation) = collation {
        return Ok(CommonType::Text(collation));
    }
    let known = subq.as_deref().map(|sq| (&*sq.store, sq.ctes, sq.depth));
    let outer = subq.as_deref().and_then(|sq| sq.outer);
    let numeric = DerivedCollation::new(Collation::Binary, Coercibility::Numeric);
    CommonType::of(
        branches,
        digits,
        scope,
        known,
        outer,
        ctx,
        params,
        &mut |_| Ok(numeric),
    )
}
