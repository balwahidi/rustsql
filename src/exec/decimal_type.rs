//! The `DECIMAL(precision, scale)` that arithmetic, rounding and sums give, as in MySQL.

use super::*;

/// How many digits an exact number has, and how many of them are after the point.
pub(super) type Size = (u8, u8);

/// Gives the type of a part of an expression.
type Infer<'i> = &'i mut dyn FnMut(&Expr<'_>) -> Result<ColumnType, SqlError>;

/// The numbers that a column or a function of type `col` can give.
pub(super) fn size_of_type(col: ColumnType) -> Size {
    match col {
        ColumnType::Decimal { precision, scale } => (precision, scale),
        ColumnType::TinyInt | ColumnType::TinyIntUnsigned => (3, 0),
        ColumnType::Year => (4, 0),
        ColumnType::SmallInt | ColumnType::SmallIntUnsigned => (5, 0),
        ColumnType::Time => (7, 0),
        ColumnType::MediumInt | ColumnType::MediumIntUnsigned | ColumnType::Date => (8, 0),
        ColumnType::Int | ColumnType::IntUnsigned => (10, 0),
        ColumnType::DateTime | ColumnType::Timestamp => (14, 0),
        ColumnType::BigIntUnsigned => (20, 0),
        ColumnType::Bit(width) => (width, 0),
        _ => (19, 0),
    }
}

/// The numbers that `expr` of type `col` can give. Arithmetic with integers is `BIGINT`, but
/// has the digits of its operands.
fn size(expr: &Expr<'_>, col: ColumnType, infer: Infer<'_>) -> Result<Size, SqlError> {
    if !matches!(col, ColumnType::BigInt | ColumnType::BigIntUnsigned) {
        return Ok(size_of_type(col));
    }
    Ok(match &expr.kind {
        ExprKind::IntLit(n) => (integer_digits(*n), 0),
        ExprKind::Binary { op, left, right }
            if matches!(
                op,
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Mod
            ) =>
        {
            let col = infer(left)?;
            let left = size(left, col, infer)?;
            let col = infer(right)?;
            let right = size(right, col, infer)?;
            of_operation(*op, left, right)
        }
        ExprKind::Aggregate {
            func: AggFunc::CountStar | AggFunc::Count,
            ..
        } => (20, 0),
        _ => size_of_type(col),
    })
}

pub(super) fn integer_digits(n: i128) -> u8 {
    n.unsigned_abs().checked_ilog10().unwrap_or(0) as u8 + 1
}

/// The size of the exact result of `+ - * / %`.
fn of_operation(op: BinaryOp, (p1, s1): Size, (p2, s2): Size) -> Size {
    let (whole1, whole2) = (p1.saturating_sub(s1), p2.saturating_sub(s2));
    match op {
        BinaryOp::Div => {
            let increment = crate::stmt_env::get().div_increment;
            (
                p1.saturating_add(s2).saturating_add(increment),
                s1.saturating_add(increment),
            )
        }
        BinaryOp::Mul => (p1.saturating_add(p2), s1.saturating_add(s2)),
        BinaryOp::Mod => (p1.max(p2), s1.max(s2)),
        _ => {
            let scale = s1.max(s2);
            let whole = whole1.max(whole2).saturating_add(1);
            (whole.saturating_add(scale), scale)
        }
    }
}

/// The type of numbers of this size.
pub(super) fn of_size((precision, scale): Size) -> ColumnType {
    let scale = scale.min(MAX_DECIMAL_SCALE);
    ColumnType::Decimal {
        precision: precision.clamp(scale.max(1), MAX_DECIMAL_PRECISION),
        scale,
    }
}

/// Whether arithmetic with `expr` is unsigned, as it is with `0x01`, but not with `b'1'`.
pub(super) fn is_unsigned(expr: &Expr<'_>, col: ColumnType) -> bool {
    is_unsigned_type(col) || convert::is_hex_literal(expr) && !convert::is_bit_literal(expr)
}

/// The type of `+ - * / %` for operands of these types.
pub(super) fn arithmetic(
    op: BinaryOp,
    (left, lt): (&Expr<'_>, ColumnType),
    (right, rt): (&Expr<'_>, ColumnType),
    infer: Infer<'_>,
) -> Result<ColumnType, SqlError> {
    if is_approximate_type(lt) || is_approximate_type(rt) {
        return Ok(ColumnType::Double);
    }
    let is_decimal = |ct| matches!(ct, ColumnType::Decimal { .. });
    if op == BinaryOp::Div || is_decimal(lt) || is_decimal(rt) {
        let left = size(left, lt, infer)?;
        let right = size(right, rt, infer)?;
        return Ok(of_size(of_operation(op, left, right)));
    }
    // `%` takes the dividend's sign; the other operators are unsigned if either side is.
    let unsigned = is_unsigned(left, lt) || (op != BinaryOp::Mod && is_unsigned(right, rt));
    Ok(if unsigned {
        ColumnType::BigIntUnsigned
    } else {
        ColumnType::BigInt
    })
}

/// The type of `SUM` or `AVG`, which are exact for exact arguments and `DOUBLE` for all others.
pub(super) fn sum_or_average(
    arg: &Expr<'_>,
    col: ColumnType,
    average: bool,
    infer: Infer<'_>,
) -> Result<ColumnType, SqlError> {
    if is_approximate_type(col) {
        return Ok(ColumnType::Double);
    }
    let (precision, scale) = size(arg, col, infer)?;
    Ok(if average {
        of_size(of_operation(BinaryOp::Div, (precision, scale), (1, 0)))
    } else {
        of_size((precision.saturating_add(22), scale))
    })
}

/// The number of digits that a constant asks `ROUND` or `TRUNCATE` for; `None` if it is none.
pub(super) fn places(expr: &Expr<'_>) -> Option<i128> {
    match &expr.kind {
        ExprKind::IntLit(n) => Some(*n),
        ExprKind::UnaryPos(e) => places(e),
        ExprKind::UnaryNeg(e) => Some(-places(e)?),
        _ => None,
    }
}

/// The type of `ROUND(x, places)` for a `DECIMAL`; `places` is `None` if it is no constant.
pub(super) fn rounded((precision, scale): Size, places: Option<i128>) -> ColumnType {
    let places = places.unwrap_or(i128::from(scale));
    let kept = places.clamp(0, i128::from(scale)) as u8;
    // `9.9` can become `10`.
    let carry = places < i128::from(scale) || places == 0;
    of_size((
        precision
            .saturating_sub(scale - kept)
            .saturating_add(u8::from(carry)),
        kept,
    ))
}

/// The type of `FLOOR` and `CEIL` for a `DECIMAL`. A short one gives a `BIGINT`.
pub(super) fn whole((precision, scale): Size) -> ColumnType {
    let digits = precision
        .saturating_sub(scale)
        .saturating_add(u8::from(scale > 0));
    if digits < 19 {
        return ColumnType::BigInt;
    }
    of_size((digits, 0))
}

/// The type of the literal `text`, which is `number`.
pub(super) fn of_literal(text: &str, number: DecimalVal) -> ColumnType {
    let whole = text.split('.').next().unwrap_or("");
    let digits = match whole.trim_start_matches('0').len() {
        0 => whole.len().min(1),
        digits => digits,
    };
    let scale = number.scale().min(MAX_DECIMAL_SCALE);
    of_size((
        digits.min(usize::from(MAX_DECIMAL_PRECISION)) as u8 + scale,
        scale,
    ))
}

/// The type that a number has which comes without one.
pub(super) fn of_value(number: DecimalVal) -> ColumnType {
    let scale = number.scale().min(MAX_DECIMAL_SCALE);
    let whole = number.digits().saturating_sub(number.scale());
    of_size((whole + scale, scale))
}

/// The type of the keys of an index on `expr`, which has the type `col`.
///
/// A quotient has more digits than its type, and conditions compare them. So the keys have them too:
/// otherwise a condition would find other rows with the index than without it.
pub(super) fn of_index_key(expr: &Expr<'_>, col: ColumnType) -> ColumnType {
    let ColumnType::Decimal { precision, scale } = col else {
        return col;
    };
    let is_rounded = matches!(
        &expr.kind,
        ExprKind::FuncCall { name, .. }
            if matches!(resolve_scalar_func(name), Some(ScalarFunc::Round))
    ) || matches!(expr.kind, ExprKind::Cast { .. });
    let divides = |kind: &ExprKind<'_>| {
        matches!(
            kind,
            ExprKind::Binary {
                op: BinaryOp::Div,
                ..
            }
        )
    };
    if is_rounded || !scan::expr_any(expr, &divides) {
        return col;
    }
    let whole = precision - scale;
    let scale = MAX_DECIMAL_SCALE
        .min(MAX_DECIMAL_PRECISION - whole)
        .max(scale);
    of_size((whole + scale, scale))
}
