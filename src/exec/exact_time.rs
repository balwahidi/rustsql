//! Dates and times as exact numbers: `2024-01-02 03:04:05.50` of a `DATETIME(2)` is the `DECIMAL`
//! `20240102030405.50` in arithmetic, `SUM` and `AVG`.

use super::*;

/// The type of a value of type `col` with `fsp` fraction digits as a number.
pub(super) fn type_of(col: ColumnType, fsp: u8) -> ColumnType {
    let digits = match col {
        ColumnType::DateTime | ColumnType::Timestamp => 14,
        ColumnType::Time => 7,
        _ => return col,
    };
    if fsp == 0 {
        return col;
    }
    ColumnType::Decimal {
        precision: digits + fsp,
        scale: fsp,
    }
}

/// The number that `value`, of a type with `fsp` fraction digits, is; any other value than a time
/// stays as it is.
pub(super) fn number(value: EvalValue<'_>, fsp: u8) -> EvalValue<'_> {
    let (EvalValue::DateTime(us) | EvalValue::Time(us)) = &value else {
        return value;
    };
    // A value with more digits than its type keeps them.
    let fsp = if us % 10i64.pow(6 - u32::from(fsp.min(6))) == 0 {
        fsp
    } else {
        6
    };
    let exact = match convert::temporal_number(&value) {
        EvalValue::Int(n) if fsp > 0 => DecimalVal::from_i128(n),
        EvalValue::Decimal(d) => d,
        whole => return whole,
    };
    exact
        .rescale(MAX_DECIMAL_PRECISION, fsp)
        .map_or(EvalValue::Null, EvalValue::Decimal)
}

/// The number of a date or time with at least `fsp` fraction digits.
pub(super) fn with_digits(value: EvalValue<'_>, fsp: u8) -> EvalValue<'_> {
    let number = match &value {
        EvalValue::Decimal(d) => Some(*d),
        EvalValue::Int(n) => Some(DecimalVal::from_i128(*n)),
        EvalValue::Date(_) => match convert::temporal_number(&value) {
            EvalValue::Int(n) => Some(DecimalVal::from_i128(n)),
            _ => None,
        },
        _ => None,
    };
    number
        .filter(|n| n.scale() < fsp)
        .and_then(|n| n.rescale(MAX_DECIMAL_PRECISION, fsp).ok())
        .map_or(value, EvalValue::Decimal)
}

pub(super) fn is_time(value: &EvalValue<'_>) -> bool {
    matches!(value, EvalValue::DateTime(_) | EvalValue::Time(_))
}

/// How many fraction digits the type of `expr`, a date or time, has.
pub(super) fn fraction_digits(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&SubqueryExecCtx<'_, '_>>,
) -> u8 {
    let outer = subq.and_then(|sq| sq.outer).map(OuterScope::Ctx);
    infer_expr_temporal_fsp(
        expr,
        scope,
        aliases,
        subq.map(|sq| &*sq.store),
        outer.as_ref(),
        subq.and_then(|sq| sq.ctes),
        Some(ctx),
        params,
        subq.map_or(0, |sq| sq.depth),
    )
}

/// The operand `value` of arithmetic or of a sum, which `expr` gave.
#[inline]
pub(super) fn operand<'a>(
    expr: &Expr<'_>,
    value: EvalValue<'a>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: &Option<&mut SubqueryExecCtx<'_, '_>>,
) -> EvalValue<'a> {
    if !is_time(&value) {
        return value;
    }
    let digits = fraction_digits(expr, scope, aliases, ctx, params, subq.as_deref());
    number(value, digits)
}
