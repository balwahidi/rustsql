//! `CAST` to a number, as in MySQL: a string gives the number it starts with, a number that does
//! not fit gives the nearest one that does, and both give a warning. A statement that writes rows
//! in strict mode fails instead.

use super::convert::number_prefix;
use super::functions::SessionFunctions;
use super::*;

const MAX_UNSIGNED: i128 = u64::MAX as i128;
/// Skipped before a number in a string.
const SPACES: [char; 4] = [' ', '\t', '\n', '\r'];

/// Why a number is not exactly the value that was cast.
pub(super) enum Problem {
    Truncated {
        kind: &'static str,
        text: String,
    },
    /// A JSON value that is no number, or a string that is not only a number.
    InvalidJson {
        kind: &'static str,
    },
    JsonOutOfRange {
        kind: &'static str,
    },
    OutOfRange,
    NoYear(String),
    /// A string with a number that was read as its two's complement.
    Complement(&'static str),
    /// A `DOUBLE` that does not fit. MySQL warns only about the value of a column. For the result
    /// of a computation it gives an error.
    LargeDouble,
    /// The number does not fit. MySQL gives no warning.
    Silent,
}

impl Problem {
    fn report(self, operand: &Expr<'_>, functions: &SessionFunctions) {
        let source = || match &operand.kind {
            ExprKind::Column { column, .. } => column.name.to_string(),
            ExprKind::FuncCall { name, .. } => name.to_ascii_lowercase(),
            _ => String::new(),
        };
        let (code, message) = match self {
            Self::Truncated { kind, text } => {
                (1292, format!("Truncated incorrect {kind} value: '{text}'"))
            }
            Self::InvalidJson { kind } => (
                3156,
                format!(
                    "Invalid JSON value for CAST to {kind} from column {} at row 1",
                    source()
                ),
            ),
            Self::JsonOutOfRange { kind } => (
                3155,
                format!(
                    "Out of range JSON value for CAST to {kind} from column {} at row 1",
                    source()
                ),
            ),
            Self::OutOfRange => (
                1264,
                format!("Out of range value for column '{}' at row 1", source()),
            ),
            Self::NoYear(text) => (1525, format!("Incorrect YEAR value: '{text}'")),
            Self::Complement(message) => (1105, message.to_owned()),
            Self::LargeDouble | Self::Silent => return,
        };
        functions.warn(code, message);
    }
}

/// `CAST(operand AS target)` for a number type as target.
pub(super) fn cast(
    operand: &Expr<'_>,
    value: &EvalValue<'_>,
    target: CastType,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<EvalValue<'static>, SqlError> {
    let text;
    let value = match value {
        // Only a literal such as 0x41 is a number, every other binary string is text.
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b)
            if !functions::is_number_literal(operand) =>
        {
            text = EvalValue::Text(String::from_utf8_lossy(b));
            &text
        }
        // The year of today.
        EvalValue::Time(_) if target == CastType::Year => {
            text = functions::datetime::cast_date(value, ctx);
            &text
        }
        value => value,
    };
    let (number, problems) = read(value, target);
    for mut problem in problems {
        if matches!(problem, Problem::LargeDouble) && target != CastType::Year {
            if is_computed(operand) {
                let text = format_expr_brief(operand, None);
                return Err(SqlError::unsigned_out_of_range(
                    format!("BIGINT value is out of range in '{text}'"),
                    Some(span),
                ));
            }
            if let EvalValue::Float(f) = value
                && gives_column(operand)
            {
                problem = Problem::Truncated {
                    kind: "INTEGER",
                    text: format_f64(*f),
                };
            }
        }
        problem.report(operand, &ctx.config.functions);
    }
    ctx.config.functions.check_failure(span)?;
    Ok(number)
}

/// Whether the value is the result of a computation, not one that is only passed on.
fn is_computed(operand: &Expr<'_>) -> bool {
    match &operand.kind {
        ExprKind::UnaryNeg(_) | ExprKind::Binary { .. } | ExprKind::Cast { .. } => true,
        ExprKind::UnaryPos(inner) => is_computed(inner),
        ExprKind::FuncCall { name, .. } => {
            !name.eq_ignore_ascii_case("IF") && !name.eq_ignore_ascii_case("NULLIF")
        }
        ExprKind::Aggregate { func, .. } => !matches!(func, AggFunc::Min | AggFunc::Max),
        _ => false,
    }
}

/// Whether the value is that of a column, or of one that `IF` and the like pass on.
fn gives_column(operand: &Expr<'_>) -> bool {
    !matches!(operand.kind, ExprKind::Aggregate { .. }) && expr_has_any_column(operand)
}

pub(super) fn read(value: &EvalValue<'_>, target: CastType) -> (EvalValue<'static>, Vec<Problem>) {
    let mut problems = Vec::new();
    let number = match (value, target) {
        (EvalValue::Null, _) => EvalValue::Null,
        (_, CastType::Decimal { precision, scale }) => {
            EvalValue::Decimal(decimal(value, precision, scale, &mut problems))
        }
        (_, CastType::Year) => year(value, &mut problems),
        (_, CastType::Double) => EvalValue::Float(normalize_f64(double(value, &mut problems))),
        _ => integer(value, target == CastType::Unsigned, &mut problems),
    };
    (number, problems)
}

/// Dates and times are numbers with the digits of their parts; anything else that is a whole
/// number by itself.
fn whole(value: &EvalValue<'_>, problems: &mut Vec<Problem>) -> i128 {
    match value {
        EvalValue::Int(n) => *n,
        EvalValue::UInt(u) => i128::from(*u),
        EvalValue::Year(y) => i128::from(*y),
        EvalValue::Bit { value, .. } => i128::from(*value),
        EvalValue::Enum { idx, .. } => i128::from(*idx),
        EvalValue::Set { bits, .. } => i128::from(*bits),
        EvalValue::Bool(b) => i128::from(*b),
        EvalValue::Date(days) => {
            let (y, m, d) = days_to_ymd(*days);
            i128::from(y) * 10_000 + i128::from(m) * 100 + i128::from(d)
        }
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => match bytes_to_u64_be(b) {
            Some(u) => i128::from(u),
            None => {
                let hex: String = b.iter().map(|byte| format!("{byte:02X}")).collect();
                problems.push(Problem::Truncated {
                    kind: "BINARY",
                    text: format!("x'{hex}'"),
                });
                0
            }
        },
        _ => 0,
    }
}

/// The digits of a time or a date with a time, and its microseconds.
fn clock(value: &EvalValue<'_>) -> Option<(i128, u32)> {
    match value {
        EvalValue::DateTime(us) => {
            let (y, m, d, hh, mm, ss, micros) = datetime_to_ymdhms_us(*us);
            let date = i128::from(y) * 10_000 + i128::from(m) * 100 + i128::from(d);
            let time = i128::from(hh) * 10_000 + i128::from(mm) * 100 + i128::from(ss);
            Some((date * 1_000_000 + time, micros))
        }
        EvalValue::Time(us) => {
            let (_, hh, mm, ss, micros) = time_to_parts(us.saturating_abs());
            let time = i128::from(hh) * 10_000 + i128::from(mm) * 100 + i128::from(ss);
            Some((time, micros))
        }
        _ => None,
    }
}

fn integer(
    value: &EvalValue<'_>,
    unsigned: bool,
    problems: &mut Vec<Problem>,
) -> EvalValue<'static> {
    let n = match value {
        EvalValue::Text(s) => return integer_of_text(s, unsigned, problems),
        EvalValue::Json(s) => match parse_document(s, None) {
            Ok(JsonValue::Int(n)) => i128::from(n),
            Ok(JsonValue::UInt(n)) => i128::from(n),
            Ok(JsonValue::Bool(b)) => i128::from(b),
            Ok(JsonValue::Double(f)) => {
                clip_double(f, problems, || Problem::JsonOutOfRange { kind: "INTEGER" })
            }
            Ok(JsonValue::Decimal(d)) => clip(d.to_i128_rounded(), unsigned, problems, || {
                Problem::JsonOutOfRange { kind: "INTEGER" }
            }),
            Ok(JsonValue::String(inner)) => {
                let mut inside = Vec::new();
                let number = integer_of_text(&inner, unsigned, &mut inside);
                if !inside.is_empty() {
                    problems.push(Problem::InvalidJson { kind: "INTEGER" });
                }
                return number;
            }
            _ => {
                problems.push(Problem::InvalidJson { kind: "INTEGER" });
                0
            }
        },
        EvalValue::Decimal(d) => clip(d.to_i128_rounded(), unsigned, problems, || {
            Problem::Truncated {
                kind: "DECIMAL",
                text: d.to_string(),
            }
        }),
        EvalValue::Float32(f) => clip_double(f64::from(*f), problems, || Problem::LargeDouble),
        EvalValue::Float(f) => clip_double(*f, problems, || Problem::LargeDouble),
        EvalValue::DateTime(us) => {
            const SECOND: i64 = 1_000_000;
            let rounded = us.saturating_add(SECOND / 2).div_euclid(SECOND) * SECOND;
            clock(&EvalValue::DateTime(rounded)).map_or(0, |(n, _)| n)
        }
        EvalValue::Time(us) => {
            const SECOND: i64 = 1_000_000;
            let rounded = us.saturating_abs().saturating_add(SECOND / 2) / SECOND * SECOND;
            let n = clock(&EvalValue::Time(rounded)).map_or(0, |(n, _)| n);
            if *us < 0 { -n } else { n }
        }
        value => whole(value, problems),
    };
    if unsigned && n < 0 || !unsigned && i64::try_from(n).is_err() {
        problems.push(Problem::Silent);
    }
    wrap(n, unsigned)
}

/// A year below 100 gets its century. The string `'0'` is the year 2000, the number 0 the zero year.
fn year(value: &EvalValue<'_>, problems: &mut Vec<Problem>) -> EvalValue<'static> {
    let truncated = |text: String| Problem::Truncated { kind: "YEAR", text };
    let (n, text) = match value {
        EvalValue::Date(days) => (i128::from(days_to_ymd(*days).0), None),
        EvalValue::DateTime(us) => (i128::from(datetime_to_ymdhms_us(*us).0), None),
        EvalValue::Text(s) => {
            let body = s.trim_start_matches(SPACES);
            let digits = body.strip_prefix('+').unwrap_or(body);
            let rest = digits.trim_start_matches(|c: char| c.is_ascii_digit());
            let digits = &digits[..digits.len() - rest.len()];
            if digits.is_empty() {
                problems.push(Problem::NoYear(s.to_string()));
                return EvalValue::Null;
            }
            if !rest.is_empty() {
                problems.push(truncated(s.to_string()));
            }
            (digits.parse().unwrap_or(i128::MAX), Some(s))
        }
        value => match integer(value, false, problems) {
            EvalValue::Int(n) => (n, None),
            _ => (0, None),
        },
    };
    let full = match n {
        0 if text.is_none() => return EvalValue::Int(0),
        0..=69 => n + 2000,
        70..=99 => n + 1900,
        n => n,
    };
    match u16::try_from(full) {
        Ok(year @ 1901..=2155) => EvalValue::Year(year),
        _ => {
            if problems.is_empty() {
                problems.push(truncated(text.map_or(n.to_string(), |s| s.to_string())));
            }
            EvalValue::Null
        }
    }
}

/// `n` in the 64 bits of the type; a number of the other sign is read as its two's complement.
fn wrap(n: i128, unsigned: bool) -> EvalValue<'static> {
    let n = n.clamp(i128::from(i64::MIN), MAX_UNSIGNED);
    if unsigned {
        EvalValue::UInt(n as u64)
    } else {
        EvalValue::Int(i128::from(n as i64))
    }
}

fn clip(
    n: i128,
    unsigned: bool,
    problems: &mut Vec<Problem>,
    problem: impl Fn() -> Problem,
) -> i128 {
    let most = if unsigned {
        MAX_UNSIGNED
    } else {
        i128::from(i64::MAX)
    };
    let clipped = n.clamp(i128::from(i64::MIN), most);
    if clipped != n {
        problems.push(problem());
    }
    clipped
}

/// A `DOUBLE` goes through a signed integer, also on its way to an unsigned one.
fn clip_double(f: f64, problems: &mut Vec<Problem>, problem: impl Fn() -> Problem) -> i128 {
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    let rounded = f.round_ties_even();
    if !(-TWO_POW_63..TWO_POW_63).contains(&rounded) {
        problems.push(problem());
    }
    i128::from(rounded as i64)
}

fn integer_of_text(text: &str, unsigned: bool, problems: &mut Vec<Problem>) -> EvalValue<'static> {
    let body = text.trim_start_matches(SPACES);
    let negative = body.starts_with('-');
    let digits = body.strip_prefix(['-', '+']).unwrap_or(body);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let magnitude = digits[..end].bytes().fold(0i128, |n, digit| {
        n.saturating_mul(10)
            .saturating_add(i128::from(digit - b'0'))
    });
    let n = if negative { -magnitude } else { magnitude };
    let fits = (i128::from(i64::MIN)..=MAX_UNSIGNED).contains(&n);
    if end == 0 || !fits || !digits[end..].trim_end_matches(SPACES).is_empty() {
        problems.push(Problem::Truncated {
            kind: "INTEGER",
            text: text.to_owned(),
        });
    }
    if fits && unsigned && n < 0 {
        problems.push(Problem::Complement(
            "Cast to unsigned converted negative integer to its positive complement",
        ));
    } else if fits && !unsigned && n > i128::from(i64::MAX) {
        problems.push(Problem::Complement(
            "Cast to signed converted positive out-of-range integer to its negative complement",
        ));
    }
    wrap(n, unsigned)
}

/// The nearest `DECIMAL(precision,scale)`.
fn decimal(
    value: &EvalValue<'_>,
    precision: u8,
    scale: u8,
    problems: &mut Vec<Problem>,
) -> DecimalVal {
    // Beyond the digits that a decimal can hold, only the sign is known.
    let of_double = |f: f64| -> Result<DecimalVal, bool> {
        let f = normalize_f64(f);
        if !f.is_finite() || f.abs() >= 1e38 {
            return Err(f < 0.0);
        }
        let digits = (usize::from(scale) + usize::from(crate::stmt_env::get().div_increment))
            .min(usize::from(MAX_DECIMAL_SCALE));
        DecimalVal::parse_str(&format_f64(f))
            .or_else(|_| DecimalVal::parse_str(&format!("{f:.digits$}")))
            .map_err(|_| f < 0.0)
    };
    let of_text = |text: &str, problems: &mut Vec<Problem>| {
        let prefix = number_prefix(text);
        if prefix.rest || prefix.digits.is_empty() {
            problems.push(Problem::Truncated {
                kind: "DECIMAL",
                text: text.to_owned(),
            });
        }
        if prefix.digits.is_empty() {
            return Ok(DecimalVal::from_i128(0));
        }
        DecimalVal::parse_str(prefix.digits).or_else(|_| of_double(prefix.value))
    };
    let mut beyond = Problem::OutOfRange;
    let number = match value {
        EvalValue::Decimal(d) => Ok(*d),
        EvalValue::Float32(f) => of_double(f64::from(*f)),
        EvalValue::Float(f) => of_double(*f),
        EvalValue::Text(s) => of_text(s, problems),
        EvalValue::Json(s) => {
            beyond = Problem::JsonOutOfRange { kind: "DECIMAL" };
            match parse_document(s, None) {
                Ok(JsonValue::Int(n)) => Ok(DecimalVal::from_i128(i128::from(n))),
                Ok(JsonValue::UInt(n)) => Ok(DecimalVal::from_i128(i128::from(n))),
                Ok(JsonValue::Bool(b)) => Ok(DecimalVal::from_i128(i128::from(b))),
                Ok(JsonValue::Double(f)) => of_double(f),
                Ok(JsonValue::Decimal(d)) => Ok(d),
                Ok(JsonValue::String(inner)) => {
                    let mut inside = Vec::new();
                    let number = of_text(&inner, &mut inside);
                    if !inside.is_empty() {
                        problems.push(Problem::InvalidJson { kind: "DECIMAL" });
                    }
                    number
                }
                _ => {
                    problems.push(Problem::InvalidJson { kind: "DECIMAL" });
                    Ok(DecimalVal::from_i128(0))
                }
            }
        }
        value => Ok(match clock(value) {
            Some((n, micros)) => {
                let n = n * 1_000_000 + i128::from(micros);
                let negative = matches!(value, EvalValue::Time(us) if *us < 0);
                DecimalVal::new(if negative { -n } else { n }, 6)
            }
            None => DecimalVal::from_i128(whole(value, problems)),
        }),
    };
    let negative = match number {
        Ok(number) => match number.rescale(precision, scale) {
            Ok(number) => return number,
            Err(_) => number.unscaled() < 0,
        },
        Err(negative) => negative,
    };
    problems.push(beyond);
    let most = pow10_i128(precision) - 1;
    DecimalVal::new(if negative { -most } else { most }, scale)
}

fn double(value: &EvalValue<'_>, problems: &mut Vec<Problem>) -> f64 {
    let of_text = |text: &str, problems: &mut Vec<Problem>| {
        let prefix = number_prefix(text);
        let overflow = prefix.digits.parse::<f64>().is_ok_and(f64::is_infinite);
        if prefix.rest || overflow {
            problems.push(Problem::Truncated {
                kind: "DOUBLE",
                text: text.to_owned(),
            });
        }
        prefix.value
    };
    match value {
        EvalValue::Float32(f) => f64::from(*f),
        EvalValue::Float(f) => *f,
        EvalValue::Decimal(d) => d.to_f64(),
        EvalValue::Text(s) => of_text(s, problems),
        EvalValue::Json(s) => match parse_document(s, None) {
            Ok(JsonValue::Int(n)) => n as f64,
            Ok(JsonValue::UInt(n)) => n as f64,
            Ok(JsonValue::Bool(b)) => f64::from(u8::from(b)),
            Ok(JsonValue::Double(f)) => f,
            Ok(JsonValue::Decimal(d)) => d.to_f64(),
            Ok(JsonValue::String(inner)) => {
                let mut inside = Vec::new();
                let number = of_text(&inner, &mut inside);
                if !inside.is_empty() {
                    problems.push(Problem::InvalidJson { kind: "DOUBLE" });
                }
                number
            }
            _ => {
                problems.push(Problem::InvalidJson { kind: "DOUBLE" });
                0.0
            }
        },
        value => match clock(value) {
            Some((n, micros)) => {
                let f = n as f64 + f64::from(micros) / 1_000_000.0;
                if matches!(value, EvalValue::Time(us) if *us < 0) {
                    -f
                } else {
                    f
                }
            }
            None => whole(value, problems) as f64,
        },
    }
}
