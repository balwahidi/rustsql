//! The one result type of `CASE`, `IF`, `IFNULL` and `COALESCE`.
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
    DateTime,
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
            ColumnType::DateTime => Self::DateTime,
            // A number and a date have only their text in common.
            ColumnType::Varchar(_) => Self::Text(session_connection_collation(ctx)),
            col if col.is_integer() && digits == Digits::OfType => Self::Integer,
            _ => Self::AsIs,
        })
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
            (Self::DateTime, EvalValue::Date(days)) => {
                EvalValue::DateTime(i64::from(days) * MICROS_PER_DAY)
            }
            (_, value) => value,
        }
    }
}

/// Whether a value may have to be converted to the result type.
pub(super) fn is_converted(val: &EvalValue<'_>) -> bool {
    is_not_text(val) || matches!(val, EvalValue::Bit { .. })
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
            | EvalValue::Bit { .. }
    )
}

/// Returns the collation of the first string among the `branches`, which makes all results strings.
fn text_result_collation<'e: 'x, 'x>(
    branches: impl Iterator<Item = &'x Expr<'e>>,
    derive: &mut dyn FnMut(&Expr<'_>) -> Result<DerivedCollation, SqlError>,
) -> Result<Option<Collation>, SqlError> {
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
            return Ok(Some(c.collation));
        }
    }
    Ok(None)
}

/// A number, date or `ENUM` / `SET` member as a string, so that it compares, sorts and groups with
/// the other results of the same expression.
fn as_text_result(val: EvalValue<'_>, collation: Collation) -> EvalValue<'_> {
    if !is_not_text(&val) {
        return val;
    }
    let text = match val {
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

/// Converts the value of one of the `branches` to the result type of the whole expression.
#[allow(clippy::too_many_arguments)]
pub(super) fn as_result_type<'a, 'e: 'x, 'x>(
    val: EvalValue<'a>,
    branches: impl Iterator<Item = &'x Expr<'e>> + Clone,
    digits: Digits,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: &mut Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<EvalValue<'a>, SqlError> {
    if !is_converted(&val) {
        return Ok(val);
    }
    let result = common_type(branches, digits, scope, aliases, ctx, params, subq)?;
    Ok(result.convert(val))
}

/// The type that the `branches` have in common.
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
