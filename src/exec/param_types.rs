//! The types of the parameters of a prepared statement.
//!
//! As in MySQL, the place of a `?` gives it a type when the statement is prepared, which the client
//! is told. Some clients choose by it how they send a value.
//!
//! A string bound to a number is read as one where that changes a result: `'2.50' + id` is a
//! `DOUBLE`, but `? + id` with the same string is an exact number. Those places are arithmetic,
//! `ROUND`, `TRUNCATE`, the functions that return one of their arguments, and `LIMIT`. A parameter
//! that is compared with a column also reads some numbers in another way than a constant does.

use super::*;
use crate::ast::{LimitClause, LimitParam};

/// What a client is told about a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParamKind {
    Integer {
        unsigned: bool,
    },
    Decimal,
    Double,
    #[default]
    Text,
    LongText,
    Binary,
    LongBinary,
    DateTime,
    Date,
    Time,
    Year,
    Bit,
    Json,
}

impl From<ColumnType> for ParamKind {
    fn from(column: ColumnType) -> Self {
        match column {
            ColumnType::TinyInt
            | ColumnType::SmallInt
            | ColumnType::MediumInt
            | ColumnType::Int
            | ColumnType::BigInt => INTEGER,
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned => COUNT,
            ColumnType::Decimal { .. } => Self::Decimal,
            ColumnType::Float | ColumnType::Double => Self::Double,
            ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Enum | ColumnType::Set => {
                Self::Text
            }
            ColumnType::Text => Self::LongText,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) => Self::Binary,
            ColumnType::Blob => Self::LongBinary,
            ColumnType::DateTime | ColumnType::Timestamp => Self::DateTime,
            ColumnType::Date => Self::Date,
            ColumnType::Time => Self::Time,
            ColumnType::Year => Self::Year,
            ColumnType::Bit(_) => Self::Bit,
            ColumnType::Json => Self::Json,
        }
    }
}

const INTEGER: ParamKind = ParamKind::Integer { unsigned: false };
const COUNT: ParamKind = ParamKind::Integer { unsigned: true };

/// What a string that is bound to a parameter becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextAs {
    Text,
    /// The number, if it is one. MySQL uses the number that other text starts with, or 0, and
    /// warns.
    Number,
    /// The integer that it starts with, or 0.
    Count,
}

/// Where a parameter is compared with a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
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
    /// All of an `IN` list, which is compared as with `=`.
    OnlyItem,
}

impl Place {
    /// Whether the parameter is all that the column is compared with.
    fn is_alone(self) -> bool {
        matches!(
            self,
            Self::Equality | Self::NullSafe | Self::Order | Self::OnlyItem
        )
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
///   Eight digits or less have no time, which only `IN` sees for a fraction.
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
                    Place::Equality | Place::NullSafe | Place::OnlyItem => Some(Value::BigInt(0)),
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
            let value = match column {
                ColumnType::Date if n < 1e8 && !matches!(place, Place::Item | Place::OnlyItem) => {
                    return None;
                }
                _ if n < 1e8 => EvalValue::Int(n as i128),
                _ => value_to_eval(value),
            };
            convert::stored_moment(&value).map(Value::DateTime)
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

/// The type of a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamType {
    pub kind: ParamKind,
    text_as: TextAs,
    /// The column that it is compared with, see [`compared_value`].
    beside: Option<(ColumnType, Place)>,
}

impl ParamType {
    /// Whether the parameter is the one of a `LIMIT`.
    pub(crate) fn is_count(self) -> bool {
        self.text_as == TextAs::Count
    }

    fn bind(self, value: &mut Value) {
        if let Some((column, place)) = self.beside {
            if let Some(compared) = compared_value(column, place, value) {
                *value = compared;
            }
            return;
        }
        let Value::Text(text) = value else {
            return;
        };
        match self.text_as {
            TextAs::Text => {}
            TextAs::Number => {
                if let Ok(number) = DecimalVal::parse_str(text) {
                    *value = self.number(number);
                }
            }
            TextAs::Count => *value = Value::UInt(leading_count(text)),
        }
    }

    fn number(self, number: DecimalVal) -> Value {
        let integer = match self.kind {
            ParamKind::Integer { unsigned } => number.to_i128_exact().and_then(|n| {
                if unsigned {
                    u64::try_from(n).ok().map(Value::UInt)
                } else {
                    i64::try_from(n).ok().map(Value::BigInt)
                }
            }),
            _ => None,
        };
        integer.unwrap_or(Value::Decimal(number.with_wide_type()))
    }
}

/// The integer that `text` starts with, as `LIMIT` reads it: a negative one is a very large one.
fn leading_count(text: &str) -> u64 {
    let text = text.trim_start();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        return 0;
    }
    match digits[..end].parse::<u64>() {
        Ok(n) if negative => n.wrapping_neg(),
        Ok(n) => n,
        Err(_) => u64::MAX,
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

/// Notes the parameter of a `LIMIT`.
pub(crate) fn describe_count(functions: &SessionFunctions, count: LimitParam) {
    if let LimitParam::Placeholder(index, _) = count
        && functions.collects_param_types()
    {
        let param_type = ParamType {
            kind: COUNT,
            text_as: TextAs::Count,
            beside: None,
        };
        functions.set_param_type(index, param_type, false);
    }
}

pub(super) fn check_limit(
    limit: Option<LimitClause>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    let Some(limit) = limit else {
        return Ok(());
    };
    describe_count(&ctx.config.functions, limit.count);
    describe_count(&ctx.config.functions, limit.offset);
    limit.check_bound(params.len())
}

/// A parameter that is the value of a column has the type of the column.
pub(crate) fn describe_value(functions: &SessionFunctions, column: &ColumnDef, value: &Expr<'_>) {
    if functions.collects_param_types() && is_open(value) {
        let param_type = ParamType {
            kind: column.col_type.into(),
            text_as: TextAs::Text,
            beside: None,
        };
        give(functions, value, param_type, true);
    }
}

/// Like `describe_value` for the columns of the rows that `query` gives.
pub(crate) fn describe_query_values(
    functions: &SessionFunctions,
    columns: &[&ColumnDef],
    query: &QueryBody<'_>,
) {
    match query {
        QueryBody::Select(select) => {
            for (item, column) in select.projection.iter().zip(columns) {
                match item {
                    SelectProjectionItem::Expr { expr, .. } => {
                        describe_value(functions, column, expr);
                    }
                    // It stands for any number of columns.
                    _ => break,
                }
            }
        }
        QueryBody::Union(union) => {
            describe_query_values(functions, columns, &union.first);
            for branch in &union.branches {
                describe_query_values(functions, columns, &branch.body);
            }
        }
    }
}

fn give(functions: &SessionFunctions, expr: &Expr<'_>, param_type: ParamType, replace: bool) {
    match &expr.kind {
        ExprKind::Placeholder(index) => functions.set_param_type(*index, param_type, replace),
        ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => {
            give(functions, inner, param_type, replace);
        }
        ExprKind::Binary { left, right, .. } => {
            give(functions, left, param_type, replace);
            give(functions, right, param_type, replace);
        }
        _ => {}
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
    /// The clause.
    pub(super) clause: &'c str,
}

impl Context<'_, '_> {
    fn kind_of(&self, expr: &Expr<'_>) -> Option<ParamKind> {
        match &expr.kind {
            ExprKind::NullLit => return Some(ParamKind::Binary),
            ExprKind::FuncCall { name, args }
                if rounds(name) && args.first().is_some_and(is_open) =>
            {
                return Some(ParamKind::Decimal);
            }
            _ => {}
        }
        self.column_type(expr).map(ParamKind::from)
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

    fn describe(&self, expr: &Expr<'_>, kind: ParamKind) {
        self.give(expr, kind, TextAs::Text);
    }

    fn give(&self, expr: &Expr<'_>, kind: ParamKind, text_as: TextAs) {
        if is_open(expr) {
            let param_type = ParamType {
                kind,
                text_as,
                beside: None,
            };
            give(&self.ctx.config.functions, expr, param_type, false);
        }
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
            let param_type = ParamType {
                kind: column.into(),
                text_as: TextAs::Text,
                beside: Some((column, place)),
            };
            for other in others {
                give(&self.ctx.config.functions, other, param_type, false);
            }
        }
    }

    /// Parameters take the type of the first operand that has one.
    fn share<'e>(
        &self,
        operands: impl Iterator<Item = &'e Expr<'e>> + Clone,
        text_as: TextAs,
        otherwise: ParamKind,
    ) {
        if !operands.clone().any(is_open) {
            return;
        }
        let typed = operands.clone().find(|e| !is_open(e));
        let kind = match typed {
            Some(typed) => self.kind_of(typed).unwrap_or_default(),
            None => otherwise,
        };
        let is_exact = matches!(kind, ParamKind::Integer { .. } | ParamKind::Decimal);
        let text_as = if typed.is_some() && is_exact {
            text_as
        } else {
            TextAs::Text
        };
        for operand in operands {
            self.give(operand, kind, text_as);
        }
    }

    /// Notes the types that `expr` gives to parameters directly below it. Expressions come before
    /// what they consist of.
    pub(super) fn note(&self, expr: &Expr<'_>) {
        use ParamKind::{Binary, Date, DateTime, Decimal, Double, Json, Text, Year};
        match &expr.kind {
            // Nothing around it has given it a type.
            ExprKind::Placeholder(_)
                if ["where clause", "having clause", "on clause"].contains(&self.clause) =>
            {
                self.describe(expr, INTEGER);
            }
            ExprKind::Placeholder(_) => self.describe(expr, Text),
            ExprKind::UnaryNeg(_) => self.describe(expr, Double),
            ExprKind::UnaryBinary(inner) => self.describe(inner, Binary),
            ExprKind::Not(inner) => self.describe(inner, INTEGER),
            ExprKind::Binary { op, left, right } => {
                let operands = [left.as_ref(), right.as_ref()].into_iter();
                match op {
                    BinaryOp::And | BinaryOp::Or => {
                        operands.for_each(|operand| self.describe(operand, INTEGER));
                    }
                    _ if is_arithmetic(*op) => self.share(operands, TextAs::Number, Double),
                    _ => {
                        let place = match op {
                            BinaryOp::Eq | BinaryOp::Neq => Some(Place::Equality),
                            BinaryOp::NullSafeEq => Some(Place::NullSafe),
                            BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => {
                                Some(Place::Order)
                            }
                            _ => None,
                        };
                        if let Some(place) = place {
                            self.compare(left, [right.as_ref()], place);
                            self.compare(right, [left.as_ref()], place);
                        }
                        self.share(operands, TextAs::Text, Text);
                    }
                }
            }
            ExprKind::Between {
                expr, low, high, ..
            } => {
                self.compare(expr, [low.as_ref()], Place::Low);
                self.compare(expr, [high.as_ref()], Place::High);
                let operands = [expr.as_ref(), low.as_ref(), high.as_ref()];
                self.share(operands.into_iter(), TextAs::Text, Text);
            }
            ExprKind::InList { expr, list, .. } => {
                let place = match list.len() {
                    1 => Place::OnlyItem,
                    _ => Place::Item,
                };
                self.compare(expr, list, place);
                let operands = std::iter::once(expr.as_ref()).chain(list);
                self.share(operands, TextAs::Text, Text);
            }
            ExprKind::Case {
                operand,
                when_clauses,
                else_expr,
            } => {
                let conditions = when_clauses.iter().map(|(condition, _)| condition);
                match operand {
                    Some(operand) => {
                        let operands = std::iter::once(operand.as_ref()).chain(conditions);
                        self.share(operands, TextAs::Text, Text);
                    }
                    None => conditions.for_each(|c| self.describe(c, INTEGER)),
                }
                let results = when_clauses.iter().map(|(_, result)| result);
                self.share(results.chain(else_expr.as_deref()), TextAs::Number, Text);
            }
            ExprKind::Cast { expr, target } => {
                let kind = match target {
                    CastType::Signed | CastType::Unsigned => INTEGER,
                    CastType::Decimal { .. } => Decimal,
                    CastType::Char(_) => Text,
                    CastType::Binary(_) => Binary,
                    CastType::Double | CastType::Float => Double,
                    CastType::Date => Date,
                    CastType::DateTime(_) | CastType::Time(_) => DateTime,
                    CastType::Json => Json,
                    CastType::Year => Year,
                };
                self.describe(expr, kind);
            }
            ExprKind::DateAddSub {
                base, amount, unit, ..
            } => {
                self.describe(base, moved_kind(*unit));
                self.describe(amount, amount_kind(*unit));
            }
            ExprKind::Aggregate { func, args, .. }
            | ExprKind::Window {
                func: WindowFunc::Agg(func),
                args,
                ..
            } => {
                let kind = match func {
                    AggFunc::Sum | AggFunc::Avg => Double,
                    AggFunc::Stat(StatFunc::BitAnd | StatFunc::BitOr | StatFunc::BitXor) => Binary,
                    AggFunc::Stat(_) => Decimal,
                    _ => Text,
                };
                args.iter().for_each(|arg| self.describe(arg, kind));
            }
            ExprKind::Window { func, args, .. } => {
                match func {
                    WindowFunc::Sum | WindowFunc::Avg => self.describe(&args[0], Double),
                    WindowFunc::Ntile => self.describe(&args[0], INTEGER),
                    WindowFunc::NthValue | WindowFunc::Lag | WindowFunc::Lead => {
                        if let Some(offset) = args.get(1) {
                            self.describe(offset, INTEGER);
                        }
                        let values = args.iter().step_by(2);
                        self.share(values, TextAs::Text, Text);
                    }
                    _ => {}
                }
                args.iter().for_each(|arg| self.describe(arg, Text));
            }
            ExprKind::FuncCall { name, args } => {
                if name.eq_ignore_ascii_case("TIMESTAMPADD")
                    && let [unit, amount, base] = args.as_slice()
                    && let ExprKind::StrLit(unit) = &unit.kind
                    && let Some(unit) = IntervalUnit::from_name(unit)
                {
                    self.describe(amount, amount_kind(unit));
                    self.describe(base, moved_kind(unit));
                    return;
                }
                if let Some((first, text_as, otherwise)) = shared_type(name) {
                    self.share(args.iter().skip(first), text_as, otherwise);
                }
                for (index, arg) in args.iter().enumerate() {
                    if is_open(arg) {
                        let text_as = if rounds(name) {
                            TextAs::Number
                        } else {
                            TextAs::Text
                        };
                        self.give(arg, argument_kind(name, index), text_as);
                    }
                }
            }
            // All others read text.
            ExprKind::IsNull { expr, .. }
            | ExprKind::Collate { expr, .. }
            | ExprKind::ConvertUsing { expr, .. }
            | ExprKind::InSubquery { expr, .. }
            | ExprKind::QuantifiedSubquery { expr, .. }
            | ExprKind::AssignUserVar { value: expr, .. }
            | ExprKind::MatchAgainst { query: expr, .. } => self.describe(expr, Text),
            ExprKind::Like {
                expr,
                pattern,
                escape,
                ..
            } => {
                self.describe(expr, Text);
                self.describe(pattern, Text);
                if let Some(escape) = escape {
                    self.describe(escape, Text);
                }
            }
            ExprKind::Regexp { expr, pattern, .. } => {
                self.describe(expr, Text);
                self.describe(pattern, Text);
            }
            _ => {}
        }
    }
}

/// The type of a parameter that an interval is added to.
fn moved_kind(unit: IntervalUnit) -> ParamKind {
    match unit {
        IntervalUnit::Day
        | IntervalUnit::Week
        | IntervalUnit::Month
        | IntervalUnit::Quarter
        | IntervalUnit::Year
        | IntervalUnit::YearMonth => ParamKind::Date,
        _ => ParamKind::DateTime,
    }
}

/// The type of a parameter that is the amount of an interval.
fn amount_kind(unit: IntervalUnit) -> ParamKind {
    match unit {
        IntervalUnit::Second => ParamKind::Decimal,
        IntervalUnit::Microsecond
        | IntervalUnit::Minute
        | IntervalUnit::Hour
        | IntervalUnit::Day
        | IntervalUnit::Week
        | IntervalUnit::Month
        | IntervalUnit::Quarter
        | IntervalUnit::Year => INTEGER,
        _ => ParamKind::Text,
    }
}

fn rounds(name: &str) -> bool {
    name.eq_ignore_ascii_case("ROUND") || name.eq_ignore_ascii_case("TRUNCATE")
}

/// For a function whose arguments have one type: the first of them, how it reads strings, and the
/// type if all are parameters.
fn shared_type(name: &str) -> Option<(usize, TextAs, ParamKind)> {
    const SHARED: [(&str, usize, TextAs, ParamKind); 17] = [
        ("IF", 1, TextAs::Number, ParamKind::Text),
        ("COALESCE", 0, TextAs::Number, ParamKind::Text),
        ("IFNULL", 0, TextAs::Number, ParamKind::Text),
        ("GREATEST", 0, TextAs::Number, ParamKind::Text),
        ("LEAST", 0, TextAs::Number, ParamKind::Text),
        ("MOD", 0, TextAs::Number, ParamKind::Double),
        ("DIV", 0, TextAs::Number, INTEGER),
        ("NULLIF", 0, TextAs::Text, ParamKind::Text),
        ("FIELD", 0, TextAs::Text, ParamKind::Text),
        ("STRCMP", 0, TextAs::Text, ParamKind::Text),
        ("TIMEDIFF", 0, TextAs::Text, ParamKind::Text),
        ("ROW KEY", 0, TextAs::Text, ParamKind::Text),
        ("&", 0, TextAs::Text, ParamKind::Binary),
        ("|", 0, TextAs::Text, ParamKind::Binary),
        ("^", 0, TextAs::Text, ParamKind::Binary),
        ("<<", 0, TextAs::Text, ParamKind::Binary),
        (">>", 0, TextAs::Text, ParamKind::Binary),
    ];
    SHARED
        .iter()
        .find(|(function, ..)| function.eq_ignore_ascii_case(name))
        .map(|&(_, first, text_as, otherwise)| (first, text_as, otherwise))
}

/// The types of the arguments of the functions that read more than text. The letters after `*`
/// are repeated: `S`tring, `B`inary, `I`nteger, `D`ouble, `N`umeric, date`T`ime, `d`ate, `t`ime,
/// `J`SON.
#[rustfmt::skip]
const SIGNATURES: &[(&str, &[&str])] = &[
    ("*D", &[
        "ABS", "ACOS", "ASIN", "ATAN", "ATAN2", "CEIL", "CEILING", "COS", "COT", "DEGREES", "EXP",
        "FLOOR", "FORMAT_BYTES", "FORMAT_PICO_TIME", "LN", "LOG", "LOG10", "LOG2", "POW", "POWER",
        "RADIANS", "RAND", "SIGN", "SIN", "SLEEP", "SQRT", "TAN",
    ]),
    ("*I", &[
        "BIN", "CHAR", "CONV", "FROM_DAYS", "INET_NTOA", "INTERVAL", "LAST_INSERT_ID", "MAKEDATE",
        "OCT", "PERIOD_ADD", "PERIOD_DIFF", "RANDOM_BYTES", "SPACE", "XOR", "IS TRUE", "IS FALSE",
    ]),
    ("I*S", &["BENCHMARK", "ELT", "IF", "MAKE_SET"]),
    ("ISSS*I", &["EXPORT_SET"]),
    ("S*I", &[
        "BIN_TO_UUID", "GET_LOCK", "LEFT", "MID", "REPEAT", "RIGHT", "SHA2", "SUBSTR", "SUBSTRING",
        "UUID_TO_BIN",
    ]),
    ("SI*S", &["LPAD", "RPAD"]),
    ("SII*S", &["INSERT"]),
    ("SS*I", &["LOCATE", "SUBSTRING_INDEX"]),
    ("SSII*S", &["REGEXP_INSTR", "REGEXP_SUBSTR"]),
    ("SSSII*S", &["REGEXP_REPLACE"]),
    ("*B", &["BIT_COUNT", "~"]),
    ("*T", &[
        "DATEDIFF", "DAY", "DAYNAME", "DAYOFMONTH", "DAYOFWEEK", "DAYOFYEAR", "HOUR", "LAST_DAY",
        "MICROSECOND", "MINUTE", "MONTH", "MONTHNAME", "QUARTER", "SECOND", "TIME", "TO_DAYS",
        "TO_SECONDS", "UNIX_TIMESTAMP", "WEEKDAY", "WEEKOFYEAR", "YEAR",
    ]),
    ("T*S", &["CONVERT_TZ", "DATE_FORMAT", "TIME_FORMAT"]),
    ("T*I", &["WEEK", "YEARWEEK"]),
    ("T*t", &["TIMESTAMP"]),
    ("S*T", &["EXTRACT", "TIMESTAMPDIFF"]),
    ("*d", &["DATE"]),
    ("*t", &["ADDTIME", "SUBTIME", "TIME_TO_SEC"]),
    ("*N", &["SEC_TO_TIME"]),
    ("N*I", &["ROUND", "TRUNCATE"]),
    ("N*S", &["FROM_UNIXTIME"]),
    ("NI*S", &["FORMAT"]),
    ("II*N", &["MAKETIME"]),
    ("*J", &[
        "JSON_DEPTH", "JSON_MERGE", "JSON_MERGE_PATCH", "JSON_MERGE_PRESERVE", "JSON_PRETTY",
        "JSON_STORAGE_FREE", "JSON_STORAGE_SIZE", "JSON_TYPE", "JSON_VALID",
    ]),
    ("J*S", &[
        "JSON_CONTAINS", "JSON_CONTAINS_PATH", "JSON_EXTRACT", "JSON_KEYS", "JSON_LENGTH",
        "JSON_REMOVE", "JSON_SEARCH",
    ]),
    ("J*SJ", &[
        "JSON_ARRAY_APPEND", "JSON_ARRAY_INSERT", "JSON_INSERT", "JSON_REPLACE", "JSON_SET",
    ]),
];

fn argument_kind(function: &str, index: usize) -> ParamKind {
    let has_name = |name: &&str| name.eq_ignore_ascii_case(function);
    let Some((signature, _)) = SIGNATURES
        .iter()
        .find(|(_, names)| names.iter().any(has_name))
    else {
        return ParamKind::Text;
    };
    let (first, repeated) = signature.split_once('*').expect("a signature has a *");
    let letter = match first.as_bytes().get(index) {
        Some(letter) => *letter,
        None => repeated.as_bytes()[(index - first.len()) % repeated.len()],
    };
    match letter {
        b'B' => ParamKind::Binary,
        b'I' => INTEGER,
        b'D' => ParamKind::Double,
        b'N' => ParamKind::Decimal,
        b'T' => ParamKind::DateTime,
        b'd' => ParamKind::Date,
        b't' => ParamKind::Time,
        b'J' => ParamKind::Json,
        _ => ParamKind::Text,
    }
}
