//! The types of the parameters of a prepared statement.
//!
//! As in MySQL, the place of a `?` gives it a type when the statement is prepared, and a string
//! bound to it is read as that type. `'2.50' + id` is a `DOUBLE`, but `? + id` with the same string
//! is an exact number. Only places that change a result are looked at: arithmetic, `ROUND`,
//! `TRUNCATE` and the functions that return one of their arguments.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamType {
    Integer { unsigned: bool },
    Decimal,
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
            Self::Decimal => None,
        };
        *value = integer.unwrap_or(Value::Decimal(number.with_wide_type()));
    }
}

/// Gives the strings among `params` the types that the statement was prepared with.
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
        ParamType::of(inferred.ok()?.0)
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
                Some(ScalarFunc::Coalesce | ScalarFunc::IfNull | ScalarFunc::Mod) => {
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
