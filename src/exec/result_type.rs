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
    Integer,
    /// A `DOUBLE`, or a `FLOAT` whose other branches are integers.
    Double {
        float: bool,
    },
    /// `today` is the first moment of the day, which a `TIME` is on.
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
        if let Some(collation) = text_result_collation(branches.clone(), derive)? {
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
                today: convert::today(0, ctx),
            },
            // A number and a date have only their text in common.
            ColumnType::Varchar(_) => Self::Text(session_connection_collation(ctx)),
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob => {
                Self::Text(Collation::Binary)
            }
            ColumnType::Bit(_) if digits == Digits::OfType => Self::Integer,
            col if col.is_integer() && digits == Digits::OfType => Self::Integer,
            _ => Self::AsIs,
        })
    }

    /// The same with `text`, which gives a temporal value as a string.
    pub(super) fn convert_with<'a>(
        self,
        value: EvalValue<'a>,
        text: impl FnOnce(EvalValue<'a>) -> EvalValue<'a>,
    ) -> EvalValue<'a> {
        match (self, value) {
            (Self::Text(collation), v @ (EvalValue::DateTime(_) | EvalValue::Time(_))) => {
                match text(v) {
                    EvalValue::Text(s) if collation == Collation::Binary => {
                        EvalValue::Bytes(Cow::Owned(s.into_owned().into_bytes()))
                    }
                    v => as_text_result(v, collation),
                }
            }
            (common, v) => common.convert(v),
        }
    }

    pub(super) fn convert(self, value: EvalValue<'_>) -> EvalValue<'_> {
        match (self, value) {
            (Self::Text(collation), value) => as_text_result(value, collation),
            // `IF` and `CASE` keep the bits of a `BIT` branch.
            (Self::Decimal(_, Digits::OfBranch), value @ EvalValue::Bit { .. }) => value,
            (
                Self::Integer | Self::Decimal(..) | Self::Double { .. },
                EvalValue::Bit { value, .. },
            ) => self.convert(EvalValue::UInt(value)),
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
            (Self::DateTime { today }, EvalValue::Time(us)) => EvalValue::DateTime(today + us),
            (_, value) => value,
        }
    }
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

/// Returns the collation of the first string among the `branches`, which makes all results strings,
/// and binary ones next to a `BIT`.
fn text_result_collation<'e: 'x, 'x>(
    branches: impl Iterator<Item = &'x Expr<'e>>,
    derive: &mut dyn FnMut(&Expr<'_>) -> Result<DerivedCollation, SqlError>,
) -> Result<Option<Collation>, SqlError> {
    let mut found: Option<DerivedCollation> = None;
    let mut has_bits = false;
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
        has_bits |= c.coercibility == Coercibility::Bits;
        if c.coercibility.is_string() && found.is_none() {
            found = Some(c);
        }
    }
    Ok(found.map(|c| match c.coercibility {
        Coercibility::Explicit => c.collation,
        _ if has_bits => Collation::Binary,
        _ => c.collation,
    }))
}

/// A number, date or `ENUM` / `SET` member as a string, so that it compares, sorts and groups with
/// the other results of the same expression.
fn as_text_result(val: EvalValue<'_>, collation: Collation) -> EvalValue<'_> {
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
    if !is_converted(&val) || has_type_of_inner_case(chosen, branches.clone(), digits, params) {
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
        operand_collation(e, scope, aliases, ctx, params, subq)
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
