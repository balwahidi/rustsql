//! Numeric functions.

use super::*;

/// A `DOUBLE` function of one number, `NULL` where `eval` has no value.
macro_rules! math {
    ($name:literal, $eval:expr) => {
        Function {
            names: &[$name],
            min_args: 1,
            max_args: 1,
            result: |_| Ok(ResultType::double(false)),
            eval: |call| {
                let v = call.value(0)?;
                if matches!(v, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let x = call.real(0, &v);
                let f: fn(&mut Call<'_, '_, '_, '_, '_>, f64) -> Result<Option<f64>, SqlError> =
                    $eval;
                Ok(f(call, x)?.map_or(EvalValue::Null, EvalValue::Float))
            },
            ..Function::PURE
        }
    };
}

/// A finite result, or MySQL's error 1690.
fn finite(call: &Call<'_, '_, '_, '_, '_>, v: f64) -> Result<Option<f64>, SqlError> {
    if v.is_finite() {
        Ok(Some(normalize_f64(v)))
    } else {
        Err(call.out_of_range("DOUBLE"))
    }
}

/// `NULL` with a warning, as for the logarithm of a number that has none.
fn logarithm(call: &Call<'_, '_, '_, '_, '_>, v: f64, valid: bool) -> Option<f64> {
    if valid {
        Some(normalize_f64(v))
    } else {
        call.warn(3020, "Invalid argument for logarithm".to_owned());
        None
    }
}

fn pow(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let (a, b) = (call.value(0)?, call.value(1)?);
    if matches!(a, EvalValue::Null) || matches!(b, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let v = call.real(0, &a).powf(call.real(1, &b));
    Ok(finite(call, v)?.map_or(EvalValue::Null, EvalValue::Float))
}

fn atan(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let y = call.value(0)?;
    if matches!(y, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let y = call.real(0, &y);
    if call.args.len() == 1 {
        return Ok(EvalValue::Float(normalize_f64(y.atan())));
    }
    let x = call.value(1)?;
    if matches!(x, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let x = call.real(1, &x);
    Ok(EvalValue::Float(normalize_f64(y.atan2(x))))
}

fn rand(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let session = &call.ctx.config.functions;
    let args = call.args;
    let Some(arg) = args.first() else {
        return Ok(EvalValue::Float(session.random()));
    };
    let seed = |call: &mut Call<'_, '_, '_, '_, '_>| -> Result<u32, SqlError> {
        let v = call.value(0)?;
        Ok(match v {
            EvalValue::Null => 0,
            v => call.integer(0, &v) as u32,
        })
    };
    if expr_has_any_column(arg) {
        // A seed that changes starts the sequence again for each row.
        let seed = seed(call)?;
        return Ok(EvalValue::Float(state::Rand::seeded(seed).draw()));
    }
    let mut failed = None;
    let out = session.seeded_rand(args.as_ptr() as usize, || {
        seed(call).unwrap_or_else(|e| {
            failed = Some(e);
            0
        })
    });
    match failed {
        Some(e) => Err(e),
        None => Ok(EvalValue::Float(out)),
    }
}

/// `TRUNCATE` of a `DOUBLE`, as MySQL's `my_double_round`.
fn truncate_f64(v: f64, d: i32) -> f64 {
    let factor = 10f64.powi(d.unsigned_abs().min(400) as i32);
    let scaled = if d < 0 { v / factor } else { v * factor };
    if d < 0 && factor.is_infinite() {
        0.0
    } else if d >= 0 && !scaled.is_finite() {
        v
    } else if d < 0 {
        normalize_f64(scaled.trunc() * factor)
    } else {
        normalize_f64(scaled.trunc() / factor)
    }
}

/// `n` with the digits below `10^-d` replaced by zeros.
fn truncate_integer(n: i128, d: i128) -> i128 {
    if d >= 0 {
        return n;
    }
    match u32::try_from(-d).ok().and_then(|p| 10i128.checked_pow(p)) {
        Some(unit) => n / unit * unit,
        None => 0,
    }
}

fn truncate(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let (x, d) = (call.value(0)?, call.value(1)?);
    if matches!(x, EvalValue::Null) || matches!(d, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let d = call.integer(1, &d).clamp(-400, 400);
    Ok(match x {
        EvalValue::Int(n) => EvalValue::Int(truncate_integer(n, d)),
        EvalValue::UInt(u) => EvalValue::UInt(truncate_integer(i128::from(u), d) as u64),
        EvalValue::Year(y) => EvalValue::Int(truncate_integer(i128::from(y), d)),
        EvalValue::Decimal(dec) => {
            let scale = i128::from(dec.scale());
            let kept = d.clamp(0, scale) as u8;
            let cut = i128::from(kept) - d;
            let unit = 10i128.checked_pow((scale - i128::from(kept)) as u32);
            let shifted = unit.map_or(0, |u| dec.unscaled() / u);
            // A negative `d` also clears digits left of the point.
            let out = if d < 0 {
                truncate_integer(shifted, -cut)
            } else {
                shifted
            };
            EvalValue::Decimal(DecimalVal::new(out, kept))
        }
        x => EvalValue::Float(truncate_f64(call.real(0, &x), d as i32)),
    })
}

fn truncate_type(args: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    let not_null = args[0].not_null && args[1].not_null;
    let digits = match args[1].expr.kind {
        ExprKind::IntLit(d) => Some(d),
        ExprKind::UnaryNeg(_) => Some(0),
        _ => None,
    };
    let column = matches!(args[0].expr.kind, ExprKind::Column { .. });
    if matches!(args[0].expr.kind, ExprKind::NullLit) {
        return Ok(ResultType::double(false));
    }
    Ok(match args[0].col {
        ColumnType::Decimal { precision, scale } => {
            let kept = digits.map_or(scale, |d| d.clamp(0, i128::from(scale)) as u8);
            let col = ColumnType::Decimal {
                precision: (precision.saturating_sub(scale) + kept).max(1),
                scale: kept,
            };
            ResultType::new(col, not_null)
        }
        ct if is_approximate_type(ct) || read_as_double(args[0].expr, ct) => {
            ResultType::double(not_null)
        }
        ct => {
            let col = if is_unsigned_type(ct) {
                ColumnType::BigIntUnsigned
            } else {
                ColumnType::BigInt
            };
            ResultType::new(col, not_null).len(if column { args[0].chars() } else { 21 })
        }
    })
}

/// Reads `text` as a number in `base` the way `strtoll` does, stopping at the first other
/// character. The flag says whether MySQL warns about it.
fn parse_in_base(text: &[u8], base: u32, signed: bool) -> (u64, bool) {
    let text = text.trim_ascii_start();
    let (negative, digits) = match text.first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let mut value = 0u64;
    let mut overflow = false;
    let mut used = 0;
    for &b in digits {
        let Some(d) = char::from(b).to_digit(base) else {
            break;
        };
        used += 1;
        match value
            .checked_mul(u64::from(base))
            .and_then(|v| v.checked_add(u64::from(d)))
        {
            Some(v) => value = v,
            None => overflow = true,
        }
    }
    let rest = digits[used..].trim_ascii();
    let mut bad = used == 0 || (!rest.is_empty() && rest[0] != b'.');
    if signed {
        let limit = i64::MAX as u64 + u64::from(negative);
        if overflow || value > limit {
            value = limit;
            bad = true;
        }
    } else if overflow {
        return (u64::MAX, true);
    }
    if negative {
        value = value.wrapping_neg();
    }
    (value, bad)
}

fn digits_in_base(value: u64, base: i32) -> String {
    let negative = base < 0 && (value as i64) < 0;
    let mut v = if negative {
        (value as i64).unsigned_abs()
    } else {
        value
    };
    let base = u64::from(base.unsigned_abs());
    let mut out = Vec::new();
    loop {
        out.push(char::from_digit((v % base) as u32, base as u32).unwrap_or('0'));
        v /= base;
        if v == 0 {
            break;
        }
    }
    if negative {
        out.push('-');
    }
    out.iter().rev().collect::<String>().to_ascii_uppercase()
}

/// `CONV(n, from, to)`, with `from` and `to` already known.
fn convert_base(
    call: &mut Call<'_, '_, '_, '_, '_>,
    v: EvalValue<'_>,
    from: i128,
    to: i128,
) -> Result<EvalValue<'static>, SqlError> {
    let valid = |base: i128| (2..=36).contains(&base.unsigned_abs());
    if !valid(from) || !valid(to) {
        return Ok(EvalValue::Null);
    }
    let value = match convert::literal_number(&call.args[0], v) {
        // A hexadecimal or bit literal is already a number.
        EvalValue::UInt(literal) if convert::is_hex_literal(&call.args[0]) => literal,
        EvalValue::Bit { value, .. } => value,
        ref v => {
            let text = call.text_of(0, v);
            if text.is_empty() {
                return Ok(EvalValue::Null);
            }
            let (value, bad) = parse_in_base(text.as_bytes(), from.unsigned_abs() as u32, from < 0);
            if bad {
                call.warn(1292, format!("Truncated incorrect DECIMAL value: '{text}'"));
            }
            value
        }
    };
    Ok(EvalValue::Text(Cow::Owned(digits_in_base(
        value, to as i32,
    ))))
}

fn conv(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(mut values) = call.non_null_values()? else {
        return Ok(EvalValue::Null);
    };
    let from = call.integer(1, &values[1]);
    let to = call.integer(2, &values[2]);
    convert_base(call, values.swap_remove(0), from, to)
}

fn conv_type(_: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    Ok(ResultType::new(ColumnType::Varchar(65), false))
}

fn base_of_ten(
    call: &mut Call<'_, '_, '_, '_, '_>,
    to: i128,
) -> Result<EvalValue<'static>, SqlError> {
    let v = call.value(0)?;
    if matches!(v, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    convert_base(call, v, 10, to)
}

const BASE_TEXT: Function = Function {
    collation: CollationRule::Text(|_| false),
    result: conv_type,
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    math!("ACOS", |_, x| Ok((-1.0..=1.0)
        .contains(&x)
        .then(|| x.acos()))),
    math!("ASIN", |_, x| Ok((-1.0..=1.0)
        .contains(&x)
        .then(|| x.asin()))),
    math!("COS", |_, x| Ok(Some(x.cos()))),
    math!("SIN", |_, x| Ok(Some(normalize_f64(x.sin())))),
    math!("TAN", |call, x| finite(call, x.tan())),
    math!("COT", |call, x| finite(call, 1.0 / x.tan())),
    math!("EXP", |call, x| finite(call, x.exp())),
    math!("LN", |call, x| Ok(logarithm(call, x.ln(), x > 0.0))),
    math!("LOG10", |call, x| Ok(logarithm(call, x.log10(), x > 0.0))),
    math!("LOG2", |call, x| Ok(logarithm(call, x.log2(), x > 0.0))),
    math!("SQRT", |_, x| Ok((x >= 0.0).then(|| x.sqrt()))),
    Function {
        names: &["DEGREES"],
        result: |args| Ok(ResultType::double(args[0].not_null)),
        eval: |call| {
            let v = call.value(0)?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let v = call.real(0, &v) * (180.0 / std::f64::consts::PI);
            Ok(finite(call, v)?.map_or(EvalValue::Null, EvalValue::Float))
        },
        min_args: 1,
        max_args: 1,
        ..Function::PURE
    },
    Function {
        names: &["RADIANS"],
        result: |args| Ok(ResultType::double(args[0].not_null)),
        eval: |call| {
            let v = call.value(0)?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let v = call.real(0, &v) * (std::f64::consts::PI / 180.0);
            Ok(finite(call, v)?.map_or(EvalValue::Null, EvalValue::Float))
        },
        min_args: 1,
        max_args: 1,
        ..Function::PURE
    },
    Function {
        names: &["LOG"],
        min_args: 1,
        max_args: 2,
        result: |_| Ok(ResultType::double(false)),
        eval: |call| {
            let Some(values) = call.non_null_values()? else {
                return Ok(EvalValue::Null);
            };
            let first = call.real(0, &values[0]);
            let out = match values.get(1) {
                None => logarithm(call, first.ln(), first > 0.0),
                Some(x) => {
                    let x = call.real(1, x);
                    let valid = first > 0.0 && first != 1.0 && x > 0.0;
                    logarithm(call, x.ln() / first.ln(), valid)
                }
            };
            Ok(out.map_or(EvalValue::Null, EvalValue::Float))
        },
        ..Function::PURE
    },
    Function {
        names: &["ATAN", "ATAN2"],
        min_args: 1,
        max_args: 2,
        result: |_| Ok(ResultType::double(false)),
        eval: atan,
        ..Function::PURE
    },
    Function {
        names: &["POW", "POWER"],
        min_args: 2,
        max_args: 2,
        result: |_| Ok(ResultType::double(false)),
        eval: pow,
        ..Function::PURE
    },
    Function {
        names: &["PI"],
        result: |_| Ok(ResultType::new(ColumnType::Double, true).len(8).decimals(6)),
        eval: |_| Ok(EvalValue::Float(std::f64::consts::PI)),
        ..Function::PURE
    },
    Function {
        names: &["SIGN"],
        min_args: 1,
        max_args: 1,
        result: |args| Ok(ResultType::int(21, args[0].not_null)),
        eval: |call| {
            let v = call.value(0)?;
            Ok(match v {
                EvalValue::Null => EvalValue::Null,
                v => {
                    let x = call.real(0, &v);
                    EvalValue::Int(i128::from(x > 0.0) - i128::from(x < 0.0))
                }
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["TRUNCATE"],
        min_args: 2,
        max_args: 2,
        result: truncate_type,
        eval: truncate,
        ..Function::PURE
    },
    Function {
        names: &["RAND"],
        max_args: 1,
        volatile: |_| true,
        check_ok: false,
        result: |args| Ok(ResultType::double(args.first().is_none_or(|a| a.not_null))),
        eval: rand,
        ..Function::PURE
    },
    Function {
        names: &["CRC32"],
        min_args: 1,
        max_args: 1,
        result: |args| Ok(ResultType::new(ColumnType::BigIntUnsigned, args[0].not_null).len(10)),
        eval: |call| {
            let v = call.value(0)?;
            Ok(match v {
                EvalValue::Null => EvalValue::Null,
                v => EvalValue::UInt(u64::from(crc32fast::hash(&call.bytes_of(0, &v)))),
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["BIT_COUNT"],
        min_args: 1,
        max_args: 1,
        result: |args| Ok(ResultType::int(21, args[0].not_null)),
        eval: |call| {
            let v = call.value(0)?;
            let ones = |bytes: &[u8]| bytes.iter().map(|b| b.count_ones()).sum::<u32>();
            let count = match v {
                EvalValue::Null => return Ok(EvalValue::Null),
                EvalValue::Bytes(ref b)
                    if b.len() > 8 && matches!(call.args[0].kind, ExprKind::HexLit(_)) =>
                {
                    call.warn(1292, "Truncated incorrect BINARY value".to_owned());
                    0
                }
                EvalValue::Bytes(ref b) => ones(b),
                EvalValue::UInt(u) => u.count_ones(),
                v => (call.integer(0, &v) as u64).count_ones(),
            };
            Ok(EvalValue::Int(i128::from(count)))
        },
        ..Function::PURE
    },
    Function {
        names: &["CONV"],
        min_args: 3,
        max_args: 3,
        eval: conv,
        ..BASE_TEXT
    },
    Function {
        names: &["BIN"],
        min_args: 1,
        max_args: 1,
        eval: |call| base_of_ten(call, 2),
        ..BASE_TEXT
    },
    Function {
        names: &["OCT"],
        min_args: 1,
        max_args: 1,
        eval: |call| base_of_ten(call, 8),
        ..BASE_TEXT
    },
];
