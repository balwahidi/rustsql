//! The types of the parameters of a prepared statement.
//!
//! As in MySQL, the place of a `?` gives it a type when the statement is prepared, and a string
//! bound to it is read as that type. `'2.50' + id` is a `DOUBLE`, but `? + id` with the same string
//! is an exact number. Only places that change a result are looked at: arithmetic, `ROUND`,
//! `TRUNCATE`, the functions that return one of their arguments, and comparisons with a column.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamType {
    Integer {
        unsigned: bool,
    },
    Decimal,
    /// Compared with a column of this type, see [`compared_value`].
    Compared {
        column: ColumnType,
        place: Place,
    },
}

/// Where a parameter is compared with a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `=` or `<>`.
    Equality,
    /// `<=>`.
    NullSafe,
    /// `<`, `<=`, `>` or `>=`.
    Order,
    /// The bounds of a `BETWEEN`.
    Low,
    High,
    /// An item of an `IN` list.
    Item,
}

impl Place {
    /// Whether the parameter is all that the column is compared with.
    fn is_alone(self) -> bool {
        matches!(self, Self::Equality | Self::NullSafe | Self::Order)
    }
}

/// Any `YEAR` between the year 0 and the others.
const NO_YEAR: i64 = 100;

/// The number that a value is, if it is one or a string of one.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Text(text) => DecimalVal::parse_str(text)
            .map(|d| d.to_f64())
            .ok()
            .or_else(|| text.parse().ok())
            .filter(|n: &f64| n.is_finite()),
        value => {
            let value = value_to_eval(value);
            convert::is_plain_number(&value)
                .then(|| convert::double(&value))
                .flatten()
        }
    }
}

/// The last moment of the month, if `value` is a day after its end such as 2024-02-30. MySQL
/// compares it with dates by its digits, and it equals none.
fn end_of_month_before(value: &Value) -> Option<i64> {
    let (year, month, day) = match value {
        Value::Text(text) => {
            let date = crate::temporal::parse_datetime(text)?;
            (date.year, date.month, date.day)
        }
        value => {
            let mut digits = number(value).filter(|n| (1e4..1e14).contains(n))? as u64;
            if digits >= 100_000_000 {
                digits /= 1_000_000;
            }
            let year = match (digits / 10_000) as u32 {
                year @ 0..70 => year + 2000,
                year @ 70..100 => year + 1900,
                year => year,
            };
            (year, (digits / 100 % 100) as u32, (digits % 100) as u32)
        }
    };
    let days = |day: u32| ymd_to_days(year as i32, month as u8, day as u8);
    if !(29..=31).contains(&day) || days(day).is_some() {
        return None;
    }
    let last = (28..day).rev().find_map(days)?;
    Some((i64::from(last) + 1) * MICROS_PER_DAY - 1)
}

/// What a number, or a string of one, that is bound to a parameter stands for next to a column,
/// if that is not what the same constant in the statement stands for:
///
/// - Next to a `YEAR` one or two digits are no year, and a string of zeros is the year 0.
/// - Next to a `DATE` a number keeps its time, and a day after the end of its month stands there.
/// - Next to a `TIME` a number that is no time matches nothing.
/// - Next to an integer a whole `DOUBLE` is that integer, as in the statement.
fn compared_value(column: ColumnType, place: Place, value: &Value) -> Option<Value> {
    let is_text = matches!(value, Value::Text(_));
    match column {
        ColumnType::Year => {
            let n = number(value)?;
            let whole = n.trunc();
            if n < 0.0 || whole > 2155.0 {
                None
            } else if whole >= 1901.0 {
                let year = match place {
                    Place::Low => n.ceil(),
                    Place::Item if n != whole => return None,
                    _ => whole,
                };
                Some(Value::BigInt(year as i64))
            } else if n == 0.0 || whole == 0.0 && place == Place::Order {
                Some(Value::BigInt(0))
            } else {
                Some(Value::BigInt(NO_YEAR))
            }
        }
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
            if let Some(end) = end_of_month_before(value) {
                return match place {
                    Place::Item => None,
                    Place::Equality | Place::NullSafe => Some(Value::BigInt(0)),
                    _ => Some(Value::DateTime(end)),
                };
            }
            if is_text {
                return None;
            }
            let n = number(value)?;
            if (0.0..1.0).contains(&n) {
                return place.is_alone().then_some(Value::BigInt(0));
            }
            // A number of eight digits or less has no time.
            convert::stored_moment(&value_to_eval(value))
                .filter(|_| n >= 1e8)
                .map(Value::DateTime)
        }
        ColumnType::Time => {
            let n = number(value)?;
            let time = match value {
                Value::Text(text) if text.contains(['e', 'E']) => None,
                Value::Text(text) => crate::temporal::parse_time(text).map(|t| t.micros),
                _ if place.is_alone() => convert::time_of_number(n),
                _ => return None,
            };
            match (time, value) {
                (Some(time), Value::Text(_)) => Some(Value::Time(time)),
                (Some(_), _) => None,
                // `NULL <=> NULL` is true.
                (None, _) => (place != Place::NullSafe).then_some(Value::Null),
            }
        }
        column if column.is_integer() => match value {
            Value::Float(f) if f.fract() == 0.0 && place.is_alone() => {
                let whole = *f as i128;
                i64::try_from(whole)
                    .map(Value::BigInt)
                    .or_else(|_| u64::try_from(whole).map(Value::UInt))
                    .ok()
            }
            _ => None,
        },
        _ => None,
    }
}

impl ParamType {
    fn of(column: ColumnType) -> Option<Self> {
        match column {
            ColumnType::TinyInt
            | ColumnType::SmallInt
            | ColumnType::MediumInt
            | ColumnType::Int
            | ColumnType::BigInt => Some(Self::Integer { unsigned: false }),
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned => Some(Self::Integer { unsigned: true }),
            ColumnType::Decimal { .. } => Some(Self::Decimal),
            _ => None,
        }
    }

    /// Reads a string bound to a parameter of this type. Text that is no number stays what it is;
    /// MySQL uses the number it starts with, or 0, and warns.
    fn bind(self, value: &mut Value) {
        if let Self::Compared { column, place } = self {
            if let Some(compared) = compared_value(column, place, value) {
                *value = compared;
            }
            return;
        }
        let Value::Text(text) = value else {
            return;
        };
        let Ok(number) = DecimalVal::parse_str(text) else {
            return;
        };
        let integer = match self {
            Self::Integer { unsigned } => number.to_i128_exact().and_then(|n| {
                if unsigned {
                    u64::try_from(n).ok().map(Value::UInt)
                } else {
                    i64::try_from(n).ok().map(Value::BigInt)
                }
            }),
            _ => None,
        };
        *value = integer.unwrap_or(Value::Decimal(number.with_wide_type()));
    }
}

/// The types of a prepared statement's parameters.
#[derive(Debug, Clone, Default)]
pub struct ParamTypes {
    pub(crate) types: Vec<Option<ParamType>>,
    /// The version of the schema they were found with, or `None` to find them each time.
    pub(crate) schema: Option<u64>,
}

/// Gives `params` the types that the statement was prepared with.
pub(crate) fn bind_param_types(types: &[Option<ParamType>], params: &mut [Value]) {
    for (param_type, value) in types.iter().zip(params) {
        if let Some(param_type) = param_type {
            param_type.bind(value);
        }
    }
}

fn is_arithmetic(op: BinaryOp) -> bool {
    matches!(
        op,
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod
    )
}

/// Whether the type of `expr` comes from what is around it: a parameter, or arithmetic with
/// nothing but parameters.
fn is_open(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Placeholder(_) => true,
        ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => is_open(inner),
        ExprKind::Binary { op, left, right } => {
            is_arithmetic(*op) && is_open(right) && is_open(left)
        }
        _ => false,
    }
}

/// What is needed to infer the type of an expression.
#[derive(Clone, Copy)]
pub(super) struct Context<'c, 's> {
    pub(super) scope: Option<&'c QueryScope>,
    pub(super) store: Option<&'c QueryStore<'s>>,
    pub(super) outer: Option<&'c OuterScope<'c>>,
    pub(super) ctes: Option<&'c CteScope>,
    pub(super) ctx: EvalCtx<'c>,
    pub(super) params: &'c [Value],
    pub(super) depth: usize,
}

impl Context<'_, '_> {
    fn type_of(&self, expr: &Expr<'_>) -> Option<ParamType> {
        if let ExprKind::FuncCall { name, args } = &expr.kind
            && rounds(name)
            && args.first().is_some_and(is_open)
        {
            return Some(ParamType::Decimal);
        }
        ParamType::of(self.column_type(expr)?)
    }

    fn column_type(&self, expr: &Expr<'_>) -> Option<ColumnType> {
        let inferred = infer_expr_type(
            expr,
            self.scope,
            self.store,
            self.outer,
            self.ctes,
            self.ctx,
            self.params,
            self.depth,
        );
        inferred.ok().map(|(column, ..)| column)
    }

    /// Notes the parameters that are compared with `column`, if that is a column.
    fn compare<'e>(
        &self,
        column: &Expr<'_>,
        others: impl IntoIterator<Item = &'e Expr<'e>>,
        place: Place,
    ) {
        if !matches!(column.kind, ExprKind::Column { .. }) {
            return;
        }
        let mut others = others
            .into_iter()
            .filter(|other| matches!(other.kind, ExprKind::Placeholder(_)))
            .peekable();
        if others.peek().is_none() {
            return;
        }
        if let Some(column) = self.column_type(column) {
            for other in others {
                self.give(other, ParamType::Compared { column, place });
            }
        }
    }

    fn give(&self, expr: &Expr<'_>, param_type: ParamType) {
        match &expr.kind {
            ExprKind::Placeholder(index) => {
                self.ctx.config.functions.set_param_type(*index, param_type);
            }
            ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => self.give(inner, param_type),
            ExprKind::Binary { left, right, .. } => {
                self.give(left, param_type);
                self.give(right, param_type);
            }
            _ => {}
        }
    }

    /// Parameters take the type of the first operand that has one.
    fn share<'e>(&self, operands: impl Iterator<Item = &'e Expr<'e>> + Clone) {
        if !operands.clone().any(is_open) {
            return;
        }
        let Some(typed) = operands.clone().find(|e| !is_open(e)) else {
            return;
        };
        if let Some(param_type) = self.type_of(typed) {
            for operand in operands.filter(|e| is_open(e)) {
                self.give(operand, param_type);
            }
        }
    }

    /// Notes the types that `expr` gives to parameters directly below it.
    pub(super) fn note(&self, expr: &Expr<'_>) {
        match &expr.kind {
            ExprKind::Binary { op, left, right } if is_arithmetic(*op) => {
                self.share([left.as_ref(), right.as_ref()].into_iter());
            }
            ExprKind::Binary { op, left, right } => {
                let place = match op {
                    BinaryOp::Eq | BinaryOp::Neq => Place::Equality,
                    BinaryOp::NullSafeEq => Place::NullSafe,
                    BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => Place::Order,
                    _ => return,
                };
                self.compare(left, [right.as_ref()], place);
                self.compare(right, [left.as_ref()], place);
            }
            ExprKind::Between {
                expr, low, high, ..
            } => {
                self.compare(expr, [low.as_ref()], Place::Low);
                self.compare(expr, [high.as_ref()], Place::High);
            }
            ExprKind::InList { expr, list, .. } => {
                let place = match list.len() {
                    1 => Place::Equality,
                    _ => Place::Item,
                };
                self.compare(expr, list, place);
            }
            ExprKind::Case {
                when_clauses,
                else_expr,
                ..
            } => {
                let results = when_clauses.iter().map(|(_, result)| result);
                self.share(results.chain(else_expr.as_deref()));
            }
            ExprKind::FuncCall { name, args } if rounds(name) => {
                for (arg, param_type) in args
                    .iter()
                    .zip([ParamType::Decimal, ParamType::Integer { unsigned: false }])
                {
                    if is_open(arg) {
                        self.give(arg, param_type);
                    }
                }
            }
            ExprKind::FuncCall { name, args } => match resolve_scalar_func(name) {
                Some(ScalarFunc::If) => self.share(args.iter().skip(1)),
                Some(ScalarFunc::Coalesce | ScalarFunc::IfNull) => {
                    self.share(args.iter());
                }
                _ if ["GREATEST", "LEAST", "DIV"]
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(name)) =>
                {
                    self.share(args.iter());
                }
                _ => {}
            },
            _ => {}
        }
    }
}

fn rounds(name: &str) -> bool {
    name.eq_ignore_ascii_case("ROUND") || name.eq_ignore_ascii_case("TRUNCATE")
}
