//! Operators that have no AST node of their own. The parser makes `FuncCall` nodes for them,
//! under names that cannot be written as a function call, so every expression walker already
//! handles them.

use std::borrow::Cow;
use std::fmt::Write as _;

use super::{EvalValue, TriBool, eval_value_to_string, number_truth};
use crate::ast::Expr;
use crate::collation::Collation;
use crate::error::{Span, SqlError};
use crate::types::{ColumnType, DecimalVal, parse_date_str, parse_datetime_str, parse_time_str};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    BitAnd,
    BitOr,
    BitXor,
    BitNot,
    ShiftLeft,
    ShiftRight,
    IntDivide,
    Xor,
    IsTrue,
    IsFalse,
    /// The columns of a `COUNT(DISTINCT a, b)`.
    RowKey,
    /// A row constructor that no comparison consumed.
    Row,
    DateLiteral,
    TimeLiteral,
    TimestampLiteral,
}

impl Operator {
    const ALL: [(&'static str, Self); 15] = [
        ("&", Self::BitAnd),
        ("|", Self::BitOr),
        ("^", Self::BitXor),
        ("~", Self::BitNot),
        ("<<", Self::ShiftLeft),
        (">>", Self::ShiftRight),
        ("DIV", Self::IntDivide),
        ("XOR", Self::Xor),
        ("IS TRUE", Self::IsTrue),
        ("IS FALSE", Self::IsFalse),
        ("ROW KEY", Self::RowKey),
        ("ROW", Self::Row),
        ("DATE LITERAL", Self::DateLiteral),
        ("TIME LITERAL", Self::TimeLiteral),
        ("TIMESTAMP LITERAL", Self::TimestampLiteral),
    ];

    pub(super) fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|&(_, op)| op)
    }

    pub(super) fn check_arity(self, argc: usize, span: Span) -> Result<(), SqlError> {
        let ok = match self {
            Self::Row => return Err(SqlError::subquery_operand_columns(1, Some(span))),
            Self::RowKey => argc >= 2,
            Self::BitNot
            | Self::IsTrue
            | Self::IsFalse
            | Self::DateLiteral
            | Self::TimeLiteral
            | Self::TimestampLiteral => argc == 1,
            _ => argc == 2,
        };
        if ok {
            Ok(())
        } else {
            Err(SqlError::syntax("Incorrect operand count", Some(span)))
        }
    }

    /// Whether the scan evaluates the operator without the interpreter.
    pub(super) fn is_compiled(self) -> bool {
        matches!(
            self,
            Self::BitAnd
                | Self::BitOr
                | Self::BitXor
                | Self::BitNot
                | Self::ShiftLeft
                | Self::ShiftRight
                | Self::IntDivide
                | Self::Xor
                | Self::IsTrue
                | Self::IsFalse
        )
    }

    /// The result type, and whether it is never `NULL`, from the same of the operands.
    pub(super) fn result_type(self, args: &[(ColumnType, bool)]) -> (ColumnType, bool) {
        let not_null = args.iter().all(|&(_, nn)| nn);
        match self {
            Self::BitAnd
            | Self::BitOr
            | Self::BitXor
            | Self::BitNot
            | Self::ShiftLeft
            | Self::ShiftRight => (ColumnType::BigIntUnsigned, not_null),
            Self::IntDivide => {
                let unsigned = args.iter().any(|&(t, _)| super::is_unsigned_type(t));
                let out = if unsigned {
                    ColumnType::BigIntUnsigned
                } else {
                    ColumnType::BigInt
                };
                (out, false)
            }
            Self::Xor => (ColumnType::BigInt, not_null),
            Self::IsTrue | Self::IsFalse => (ColumnType::BigInt, true),
            Self::RowKey | Self::Row => (ColumnType::VarBinary(65535), false),
            Self::DateLiteral => (ColumnType::Date, true),
            Self::TimeLiteral => (ColumnType::Time, true),
            Self::TimestampLiteral => (ColumnType::DateTime, true),
        }
    }

    /// `collations` has one entry for each operand of a [`Operator::RowKey`].
    pub(super) fn apply(
        self,
        args: &[EvalValue<'_>],
        collations: &[Collation],
        span: Span,
    ) -> Result<EvalValue<'static>, SqlError> {
        match self {
            Self::IsTrue | Self::IsFalse => {
                let want = if self == Self::IsTrue {
                    TriBool::True
                } else {
                    TriBool::False
                };
                return Ok(EvalValue::Int(i128::from(truth(&args[0], span)? == want)));
            }
            Self::Xor => {
                let (a, b) = (truth(&args[0], span)?, truth(&args[1], span)?);
                return Ok(match (a, b) {
                    (TriBool::Unknown, _) | (_, TriBool::Unknown) => EvalValue::Null,
                    _ => EvalValue::Int(i128::from(a != b)),
                });
            }
            _ => {}
        }
        if args.iter().any(|a| matches!(a, EvalValue::Null)) {
            return Ok(EvalValue::Null);
        }
        let out = match self {
            Self::BitAnd => bits(&args[0], span)? & bits(&args[1], span)?,
            Self::BitOr => bits(&args[0], span)? | bits(&args[1], span)?,
            Self::BitXor => bits(&args[0], span)? ^ bits(&args[1], span)?,
            Self::BitNot => !bits(&args[0], span)?,
            Self::ShiftLeft => shift(bits(&args[0], span)?, bits(&args[1], span)?, true),
            Self::ShiftRight => shift(bits(&args[0], span)?, bits(&args[1], span)?, false),
            Self::IntDivide => {
                let operands = !args.iter().any(|a| matches!(a, EvalValue::Null));
                let quotient = int_divide(&args[0], &args[1], span)?;
                if operands && matches!(quotient, EvalValue::Null) {
                    crate::stmt_env::division_by_zero()?;
                }
                return Ok(quotient);
            }
            Self::RowKey => return Ok(row_key(args, collations)),
            Self::DateLiteral | Self::TimeLiteral | Self::TimestampLiteral => {
                let text = eval_value_to_string(&args[0]);
                let value = match self {
                    Self::DateLiteral => parse_date_str(&text).map(EvalValue::Date),
                    Self::TimeLiteral => parse_time_str(&text).map(EvalValue::Time),
                    _ => parse_datetime_str(&text).map(EvalValue::DateTime),
                };
                return value
                    .map_err(|_| SqlError::invalid_cast_value("temporal", &text, Some(span)));
            }
            Self::Xor | Self::IsTrue | Self::IsFalse => unreachable!("handled above"),
            Self::Row => return Err(SqlError::subquery_operand_columns(1, Some(span))),
        };
        Ok(EvalValue::UInt(out))
    }

    /// As MySQL prints the operator, from the printed operands.
    pub(super) fn print(self, args: &[String]) -> String {
        let infix = |op: &str| format!("({} {op} {})", args[0], args[1]);
        match self {
            Self::BitAnd => infix("&"),
            Self::BitOr => infix("|"),
            Self::BitXor => infix("^"),
            Self::BitNot => format!("~({})", args[0]),
            Self::ShiftLeft => infix("<<"),
            Self::ShiftRight => infix(">>"),
            Self::IntDivide => infix("DIV"),
            Self::Xor => infix("xor"),
            Self::IsTrue => format!("({} is true)", args[0]),
            Self::IsFalse => format!("({} is false)", args[0]),
            Self::RowKey => args.join(","),
            Self::Row => format!("({})", args.join(",")),
            Self::DateLiteral => format!("DATE{}", args[0]),
            Self::TimeLiteral => format!("TIME{}", args[0]),
            Self::TimestampLiteral => format!("TIMESTAMP{}", args[0]),
        }
    }
}

/// `CAST(x AS YEAR)`: a two-digit year is completed, and what is no year is `NULL`.
pub(super) fn cast_year(value: &EvalValue<'_>) -> EvalValue<'static> {
    let (number, two_digits) = match value {
        EvalValue::Date(_) | EvalValue::DateTime(_) => {
            let text = eval_value_to_string(value);
            let year = text.split('-').next().and_then(|y| y.parse::<i128>().ok());
            (year, false)
        }
        // The string `'0'` is the year 2000; the number 0 is the zero year.
        EvalValue::Text(s) => {
            let s = s.trim();
            (s.parse::<i128>().ok(), s.len() < 4)
        }
        EvalValue::Float(f) => (Some(f.round_ties_even() as i128), *f < 100.0),
        EvalValue::Decimal(d) => {
            let n = round_decimal(*d);
            (Some(n), n < 100)
        }
        other => (
            bits(other, Span::new(0, 0, 1, 1)).ok().map(i128::from),
            true,
        ),
    };
    let year = match number {
        Some(0) if !matches!(value, EvalValue::Text(_)) => Some(0),
        Some(n @ 0..=69) if two_digits => Some(n + 2000),
        Some(n @ 70..=99) if two_digits => Some(n + 1900),
        Some(n @ 1901..=2155) => Some(n),
        _ => None,
    };
    year.and_then(|y| u16::try_from(y).ok())
        .map_or(EvalValue::Null, |y| match y {
            // The zero year of a `CAST` prints as `0`, unlike that of a column.
            0 => EvalValue::Int(0),
            y => EvalValue::Year(y),
        })
}

/// The truth of a value. Unlike `AND` and `OR` here, a string counts as its number.
fn truth(value: &EvalValue<'_>, span: Span) -> Result<TriBool, SqlError> {
    match value {
        EvalValue::Text(s) => Ok(TriBool::from_bool(number_prefix(s) != 0.0)),
        EvalValue::Json(s) => Ok(TriBool::from_bool(
            s.as_ref() != "0" && s.as_ref() != "false",
        )),
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            Ok(TriBool::from_bool(temporal_number(value) != 0))
        }
        other => number_truth(other, span),
    }
}

/// The number at the start of a string, `0` if there is none.
fn number_prefix(text: &str) -> f64 {
    let text = text.trim_start();
    let mut end = text.len().min(64);
    while end > 0 {
        if text.is_char_boundary(end)
            && let Ok(v) = text[..end].parse::<f64>()
            && v.is_finite()
        {
            return v;
        }
        end -= 1;
    }
    0.0
}

/// `YYYYMMDD`, `YYYYMMDDhhmmss` or `hhmmss`, without the fraction.
fn temporal_number(value: &EvalValue<'_>) -> i128 {
    let text = eval_value_to_string(value);
    let whole = text.split('.').next().unwrap_or("");
    let digits = whole
        .bytes()
        .filter(u8::is_ascii_digit)
        .fold(0i128, |n, b| n * 10 + i128::from(b - b'0'));
    if whole.starts_with('-') {
        -digits
    } else {
        digits
    }
}

/// The 64 bits of an operand of a bit operator.
fn bits(value: &EvalValue<'_>, span: Span) -> Result<u64, SqlError> {
    let signed = |n: i128| n.clamp(i128::from(i64::MIN), i128::from(u64::MAX)) as u64;
    Ok(match value {
        EvalValue::Null => 0,
        EvalValue::Bool(b) => u64::from(*b),
        EvalValue::Int(n) => signed(*n),
        EvalValue::UInt(u) | EvalValue::Bit { value: u, .. } => *u,
        EvalValue::Year(y) => u64::from(*y),
        EvalValue::Enum { idx, .. } => u64::from(*idx),
        EvalValue::Set { bits, .. } => *bits,
        EvalValue::Float(f) => (f.round_ties_even() as i64) as u64,
        EvalValue::Float32(f) => (f.round_ties_even() as i64) as u64,
        EvalValue::Decimal(d) => signed(round_decimal(*d)),
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            signed(temporal_number(value))
        }
        EvalValue::Text(_) | EvalValue::Json(_) | EvalValue::RawStringBytes(_) => {
            let text = eval_value_to_string(value);
            let text = text.trim_start();
            let (negative, digits) = match text.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, text.strip_prefix('+').unwrap_or(text)),
            };
            let n = digits
                .bytes()
                .take_while(u8::is_ascii_digit)
                .fold(0i128, |n, b| {
                    n.saturating_mul(10).saturating_add(i128::from(b - b'0'))
                });
            signed(if negative { -n } else { n })
        }
        EvalValue::Bytes(b) => super::bytes_to_u64_be(b).ok_or_else(|| {
            SqlError::unsupported(
                "Bit operators on binary strings longer than 8 bytes are not supported",
                Some(span),
            )
        })?,
    })
}

/// Half away from zero.
fn round_decimal(d: DecimalVal) -> i128 {
    let scale = 10i128.pow(u32::from(d.scale()));
    let (whole, rest) = (d.unscaled() / scale, d.unscaled() % scale);
    if rest.unsigned_abs() >= (scale.unsigned_abs()).div_ceil(2) && d.scale() > 0 {
        whole + rest.signum()
    } else {
        whole
    }
}

fn shift(value: u64, by: u64, left: bool) -> u64 {
    let Ok(by) = u32::try_from(by) else {
        return 0;
    };
    let out = if left {
        value.checked_shl(by)
    } else {
        value.checked_shr(by)
    };
    out.unwrap_or(0)
}

fn int_divide(
    left: &EvalValue<'_>,
    right: &EvalValue<'_>,
    span: Span,
) -> Result<EvalValue<'static>, SqlError> {
    let unsigned = matches!(left, EvalValue::UInt(_)) || matches!(right, EvalValue::UInt(_));
    let range_error = || {
        let kind = if unsigned {
            "BIGINT UNSIGNED"
        } else {
            "BIGINT"
        };
        SqlError::unsigned_out_of_range(format!("{kind} value is out of range"), Some(span))
    };
    let float = |v: &EvalValue<'_>| matches!(v, EvalValue::Float(_) | EvalValue::Float32(_));
    let quotient = if float(left) || float(right) {
        let (a, b) = (as_f64(left), as_f64(right));
        if b == 0.0 {
            return Ok(EvalValue::Null);
        }
        let q = (a / b).trunc();
        if !(-1.0e38..=1.0e38).contains(&q) {
            return Err(range_error());
        }
        q as i128
    } else {
        let (a, b) = (as_decimal(left, span)?, as_decimal(right, span)?);
        if b.unscaled() == 0 {
            return Ok(EvalValue::Null);
        }
        let scale = a.scale().max(b.scale());
        let align = |d: DecimalVal| {
            10i128
                .checked_pow(u32::from(scale - d.scale()))
                .and_then(|f| d.unscaled().checked_mul(f))
                .ok_or_else(range_error)
        };
        align(a)?.checked_div(align(b)?).ok_or_else(range_error)?
    };
    if unsigned {
        u64::try_from(quotient)
            .map(EvalValue::UInt)
            .map_err(|_| range_error())
    } else {
        i64::try_from(quotient)
            .map(|v| EvalValue::Int(i128::from(v)))
            .map_err(|_| range_error())
    }
}

fn as_f64(value: &EvalValue<'_>) -> f64 {
    match value {
        EvalValue::Text(s) => number_prefix(s),
        other => super::eval_as_f64(other).unwrap_or_else(|| temporal_number(other) as f64),
    }
}

fn as_decimal(value: &EvalValue<'_>, span: Span) -> Result<DecimalVal, SqlError> {
    if let EvalValue::Text(s) = value {
        let text = s.trim();
        return Ok(DecimalVal::parse_str(text).unwrap_or_else(|_| {
            DecimalVal::parse_str(&number_prefix(text).to_string())
                .unwrap_or_else(|_| DecimalVal::new(0, 0))
        }));
    }
    if let Some(d) = super::eval_as_decimal(value) {
        return Ok(d);
    }
    Ok(DecimalVal::new(i128::from(bits(value, span)?), 0))
}

/// Equal exactly when the rows are equal under their collations.
fn row_key(args: &[EvalValue<'_>], collations: &[Collation]) -> EvalValue<'static> {
    let mut out = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        let part = match arg {
            EvalValue::Text(s) => collations
                .get(i)
                .map_or(Cow::Borrowed(s.as_bytes()), |c| c.sort_key(s)),
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => Cow::Borrowed(b.as_ref()),
            other => Cow::Owned(eval_value_to_string(other).into_bytes()),
        };
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(&part);
    }
    EvalValue::Bytes(Cow::Owned(out))
}

/// Prints the operands of an operator for `EXPLAIN` and error messages.
pub(super) fn print_call(
    name: &str,
    args: &[Expr<'_>],
    print: impl Fn(&Expr<'_>) -> String,
) -> String {
    let printed: Vec<String> = args.iter().map(&print).collect();
    match Operator::from_name(name) {
        Some(op) => op.print(&printed),
        None => {
            let mut out = format!("{name}(");
            let _ = write!(out, "{}", printed.join(", "));
            out.push(')');
            out
        }
    }
}
