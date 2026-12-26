//! `GREATEST`, `LEAST`, `INTERVAL()` and `ISNULL`.

use super::*;

/// What the arguments of `GREATEST` and `LEAST` are compared and returned as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Integer { unsigned: bool },
    Decimal { precision: u8, scale: u8 },
    Double,
    Date,
    DateTime,
    Time,
    Text { binary: bool },
}

/// Digits before and after the point of an exact number.
fn digits(arg: &ArgType<'_, '_>) -> (u8, u8) {
    match arg.expr.kind {
        ExprKind::IntLit(n) => return (decimal_type::integer_digits(n), 0),
        ExprKind::NullLit => return (0, 0),
        _ => {}
    }
    let (precision, scale) = decimal_type::size_of_type(arg.col);
    (precision.saturating_sub(scale), scale)
}

fn kind_of(args: &[ArgType<'_, '_>]) -> Kind {
    let typed = || {
        args.iter()
            .filter(|a| !matches!(a.expr.kind, ExprKind::NullLit))
    };
    let temporal = |a: &ArgType<'_, '_>| {
        matches!(
            a.col,
            ColumnType::Date | ColumnType::Time | ColumnType::DateTime | ColumnType::Timestamp
        )
    };
    if typed().next().is_some() && typed().all(temporal) {
        return if typed().all(|a| a.col == ColumnType::Date) {
            Kind::Date
        } else if typed().all(|a| a.col == ColumnType::Time) {
            Kind::Time
        } else {
            Kind::DateTime
        };
    }
    let text = |a: &ArgType<'_, '_>| {
        temporal(a)
            || a.col.is_text_like()
            || matches!(
                a.col,
                ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob
            )
    };
    if typed().any(text) {
        return Kind::Text {
            binary: typed().any(|a| a.is_binary() || matches!(a.col, ColumnType::Bit(_))),
        };
    }
    if typed().any(|a| is_approximate_type(a.col)) {
        return Kind::Double;
    }
    let decimal = typed().any(|a| matches!(a.col, ColumnType::Decimal { .. }));
    let large_unsigned = |a: &ArgType<'_, '_>| match a.expr.kind {
        ExprKind::IntLit(n) => n > i128::from(i64::MAX),
        _ => a.col == ColumnType::BigIntUnsigned,
    };
    let unsigned = typed().all(|a| large_unsigned(a) || is_unsigned_type(a.col));
    if decimal || (typed().any(large_unsigned) && !unsigned) {
        let (int, scale) = typed()
            .map(digits)
            .fold((1, 0), |(i, s), (a, b)| (i.max(a), s.max(b)));
        Kind::Decimal {
            precision: (int + scale).min(MAX_DECIMAL_PRECISION),
            scale,
        }
    } else {
        Kind::Integer { unsigned }
    }
}

fn extremum_type(args: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    let not_null = args.iter().all(|a| a.not_null);
    let chars = args.iter().map(ArgType::chars).max().unwrap_or(0);
    let fsp = args.iter().map(|a| a.fsp).max().unwrap_or(0);
    let new = |col| ResultType::new(col, not_null);
    Ok(match kind_of(args) {
        Kind::Integer { unsigned: false } => new(ColumnType::BigInt).len(chars),
        Kind::Integer { unsigned: true } => new(ColumnType::BigIntUnsigned).len(chars),
        Kind::Decimal { precision, scale } => new(ColumnType::Decimal { precision, scale }),
        Kind::Double => ResultType::double(not_null),
        Kind::Date => new(ColumnType::Date),
        Kind::DateTime => new(ColumnType::DateTime).decimals(fsp),
        Kind::Time => new(ColumnType::Time).decimals(fsp),
        Kind::Text { binary: false } => new(ColumnType::Varchar(chars)),
        Kind::Text { binary: true } => new(ColumnType::VarBinary(chars)),
    })
}

/// Whether a date among other arguments makes MySQL compare all of them as dates, and if so
/// whether as `DATE` and not as `DATETIME`.
fn compared_as_dates(types: &[ArgType<'_, '_>]) -> Option<bool> {
    if !matches!(kind_of(types), Kind::Text { .. }) {
        return None;
    }
    let has = |found: fn(ColumnType) -> bool| types.iter().any(|t| found(t.col));
    if has(|col| matches!(col, ColumnType::DateTime | ColumnType::Timestamp)) {
        Some(false)
    } else {
        has(|col| col == ColumnType::Date).then_some(true)
    }
}

/// The greatest or least of `values` as dates, in microseconds. `None` if that is no date.
fn extreme_moment(
    call: &Call<'_, '_, '_, '_, '_>,
    values: &[EvalValue<'_>],
    is_date: bool,
    keep_if: BinaryOp,
) -> Result<Option<i64>, SqlError> {
    let mut best = None;
    for (arg, value) in call.args.iter().zip(values) {
        // A TIME returned as text is parsed as a date, not attached to today.
        let text;
        let value = if call.ctx.config.functions.strict_writes()
            && matches!(value, EvalValue::Time(_))
            && choices::is_typed_as_text(arg)
        {
            text = EvalValue::Text(Cow::Owned(eval_value_to_string(value)));
            &text
        } else {
            value
        };
        let place = convert::place_among_dates(value, is_date, call.ctx, call.span)?;
        best = Some(match best {
            Some(best) if keep_if == BinaryOp::Gt => place.max(best),
            Some(best) => place.min(best),
            None => place,
        });
    }
    Ok(best.filter(|&place| convert::is_moment(place)))
}

/// The number that `GREATEST` or `LEAST` is if it compares as dates: the digits of the date, or 0
/// if it is none.
pub(in crate::exec) fn number_of_dates<'a>(
    call: &mut Call<'_, 'a, '_, '_, '_>,
) -> Result<Option<EvalValue<'a>>, SqlError> {
    let keep_if = match call.name {
        name if name.eq_ignore_ascii_case("GREATEST") => BinaryOp::Gt,
        name if name.eq_ignore_ascii_case("LEAST") => BinaryOp::Lt,
        _ => return Ok(None),
    };
    let types = call.arg_types()?;
    let Some(is_date) = compared_as_dates(&types) else {
        // In numeric context a YEAR makes MySQL read even the losing
        // string argument as a number.
        if call.ctx.config.functions.strict_writes()
            && types.iter().any(|arg| arg.col == ColumnType::Year)
        {
            for arg in types {
                if let ExprKind::StrLit(text) = &arg.expr.kind {
                    convert::double_of_text(text, call.ctx, arg.expr.span)?;
                }
            }
        }
        return Ok(None);
    };
    let Some(values) = call.non_null_values()? else {
        return Ok(Some(EvalValue::Null));
    };
    let number = match extreme_moment(call, &values, is_date, keep_if)? {
        Some(us) if is_date => convert::number_of_string(EvalValue::Date(day_of(us))),
        Some(us) => convert::number_of_string(EvalValue::DateTime(us)),
        None => EvalValue::Float(0.0),
    };
    Ok(Some(number))
}

/// Whether `GREATEST` or `LEAST` compares as dates.
pub(in crate::exec) fn is_of_dates(name: &str, types: &[ArgType<'_, '_>]) -> bool {
    ["GREATEST", "LEAST"]
        .iter()
        .any(|extremum| name.eq_ignore_ascii_case(extremum))
        && compared_as_dates(types).is_some()
}

fn day_of(micros: i64) -> i32 {
    micros.div_euclid(MICROS_PER_DAY) as i32
}

/// The fractional digits that `GREATEST` or `LEAST` shows because of an argument.
fn digits_shown(arg: &ArgType<'_, '_>, value: &EvalValue<'_>) -> u8 {
    match value {
        EvalValue::Text(text) if expr_is_deterministic_const(arg.expr) => {
            let fraction = text
                .trim()
                .rsplit_once('.')
                .map_or("", |(_, digits)| digits);
            fraction.len().min(6) as u8
        }
        _ => datetime::argument_fsp(arg),
    }
}

fn extremum(
    call: &mut Call<'_, '_, '_, '_, '_>,
    keep_if: BinaryOp,
) -> Result<EvalValue<'static>, SqlError> {
    let Some(values) = call.non_null_values()? else {
        return Ok(EvalValue::Null);
    };
    let types = call.arg_types()?;
    let kind = kind_of(&types);
    if call.ctx.config.functions.strict_writes() {
        for (arg, value) in types.iter().zip(&values) {
            if matches!(arg.expr.kind, ExprKind::Placeholder(_))
                && let EvalValue::Text(text) = value
                && types
                    .iter()
                    .all(|t| t.col.is_number() || matches!(t.expr.kind, ExprKind::Placeholder(_)))
                && types.iter().any(|t| t.col.is_number())
            {
                convert::double_of_text(text, call.ctx, arg.expr.span)?;
            }
        }
    }
    if let Some(is_date) = compared_as_dates(&types)
        && let Some(us) = extreme_moment(call, &values, is_date, keep_if)?
    {
        let text = if is_date {
            format_date(day_of(us))
        } else {
            let shown = types.iter().zip(&values).map(|(t, v)| digits_shown(t, v));
            datetime::with_precision(format_datetime(us), shown.max().unwrap_or(0))
        };
        return Ok(match kind {
            Kind::Text { binary: true } => EvalValue::Bytes(Cow::Owned(text.into_bytes())),
            _ => EvalValue::Text(Cow::Owned(text)),
        });
    }
    let mut collation = DerivedCollation::ignorable();
    if matches!(kind, Kind::Text { .. }) {
        for t in &types {
            if t.collation.coercibility != Coercibility::Numeric {
                collation = resolve_binary_collation(collation, t.collation, Some(call.span))?;
            }
        }
    }
    // Of equal strings `GREATEST` returns the last one.
    let keep_if = match (kind, keep_if) {
        (Kind::Text { .. }, BinaryOp::Gt) => BinaryOp::GtEq,
        (_, keep_if) => keep_if,
    };
    let mut best: Option<EvalValue<'static>> = None;
    for (i, v) in values.into_iter().enumerate() {
        let v = match kind {
            Kind::Integer { unsigned: false } => EvalValue::Int(call.integer(i, &v)),
            Kind::Integer { unsigned: true } => EvalValue::UInt(call.integer(i, &v) as u64),
            Kind::Decimal { scale, .. } => {
                let d = match &v {
                    EvalValue::Decimal(d) => *d,
                    v => DecimalVal::new(call.integer(i, v), 0),
                };
                EvalValue::Decimal(d.padded(scale, false).materialized())
            }
            Kind::Double => EvalValue::Float(call.real(i, &v)),
            Kind::DateTime => match v {
                EvalValue::Date(days) => EvalValue::DateTime(i64::from(days) * MICROS_PER_DAY),
                EvalValue::Time(time) => EvalValue::DateTime(convert::today(call.ctx) + time),
                v => v.into_owned(),
            },
            Kind::Date | Kind::Time => v.into_owned(),
            Kind::Text { binary: false } => EvalValue::Text(Cow::Owned(call.text_of(i, &v))),
            Kind::Text { binary: true } => EvalValue::Bytes(Cow::Owned(call.bytes_of(i, &v))),
        };
        let better = match &best {
            None => true,
            Some(b) => compare_eval_values_collated(
                &v,
                b,
                keep_if,
                collation.collation,
                call.ctx,
                call.span,
            )?
            .is_true(),
        };
        if better {
            best = Some(v);
        }
    }
    Ok(best.unwrap_or(EvalValue::Null))
}

fn interval(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let n = call.value(0)?;
    if matches!(n, EvalValue::Null) {
        return Ok(EvalValue::Int(-1));
    }
    let exact = |v: &EvalValue<'_>| {
        matches!(
            v,
            EvalValue::Int(_) | EvalValue::UInt(_) | EvalValue::Decimal(_)
        )
    };
    let mut passed = 0;
    for i in 1..call.args.len() {
        let v = call.value(i)?;
        let greater = match &v {
            EvalValue::Null => false,
            v if exact(v) && exact(&n) => compare_eval_values_collated(
                v,
                &n,
                BinaryOp::Gt,
                Collation::Binary,
                call.ctx,
                call.span,
            )?
            .is_true(),
            v => call.real(i, v) > call.real(0, &n),
        };
        if greater {
            break;
        }
        passed += 1;
    }
    Ok(EvalValue::Int(passed))
}

const EXTREMUM: Function = Function {
    min_args: 2,
    max_args: usize::MAX,
    collation: CollationRule::Text(|_| true),
    result: extremum_type,
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["GREATEST"],
        eval: |call| extremum(call, BinaryOp::Gt),
        ..EXTREMUM
    },
    Function {
        names: &["LEAST"],
        eval: |call| extremum(call, BinaryOp::Lt),
        ..EXTREMUM
    },
    Function {
        names: &["INTERVAL"],
        min_args: 2,
        max_args: usize::MAX,
        result: |_| Ok(ResultType::int(2, true)),
        eval: interval,
        ..Function::PURE
    },
    Function {
        names: &["ISNULL"],
        min_args: 1,
        max_args: 1,
        result: |_| Ok(ResultType::int(1, true)),
        eval: |call| {
            let null = matches!(call.value(0)?, EvalValue::Null);
            Ok(EvalValue::Int(i128::from(null)))
        },
        ..Function::PURE
    },
];
