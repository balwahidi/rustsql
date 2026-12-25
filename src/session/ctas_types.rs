//! What MySQL makes of the computed columns of `CREATE TABLE ... SELECT`: how many characters
//! their texts and how many digits their numbers can have. What has no rule here keeps the type of
//! the query's result.

use super::*;
use crate::ast::{AggFunc, BinaryOp, CastType, SelectProjectionItem, WindowFunc};

/// Integers of at most so many characters are an `INT`, all others a `BIGINT`.
const INT_LENGTH: u32 = 11;
const BIGINT_LENGTH: u32 = 20;
/// Digits that `/` and `AVG` add after the decimal point.
const DIVISION_DIGITS: u32 = 4;
const MAX_PRECISION: u32 = 65;
const MAX_SCALE: u32 = 30;
/// Characters of the longest `VARCHAR`.
const MAX_CHARACTERS: u32 = 16_383;
/// Bytes of the longest `VARBINARY`.
const MAX_BYTES: u32 = 65_535;
/// Bytes that a character can take.
const CHARACTER_BYTES: u32 = 4;
/// Longer than any `VARCHAR` or `VARBINARY`: what a `TEXT` or a `BLOB` can hold.
const LONG: u32 = 1 << 24;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Null,
    Integer {
        unsigned: bool,
    },
    Bits,
    Year,
    Decimal {
        scale: u32,
    },
    Real,
    Text,
    /// A binary string, whose length is in bytes. A literal, such as `0x41`, is text next to text.
    Binary {
        literal: bool,
    },
    Moment,
}

/// What an expression can give.
#[derive(Clone)]
pub(super) struct Shape {
    kind: Kind,
    /// Characters of the longest value as text. Of a `DECIMAL`, its digits.
    length: u32,
    /// The column that the values are copied from, by name or by `MIN` and `MAX`.
    column: Option<ColumnDef>,
    /// Whether all values come from `CHAR` or `BINARY` columns.
    is_fixed: bool,
}

/// A table of the query, under the name it has there.
pub(super) struct Source {
    pub called: String,
    pub columns: Vec<(String, Option<Shape>)>,
}

impl Shape {
    fn new(kind: Kind, length: u32) -> Self {
        Self {
            kind,
            length,
            column: None,
            is_fixed: false,
        }
    }

    fn integer(digits: u32, unsigned: bool) -> Self {
        Self::new(Kind::Integer { unsigned }, digits + u32::from(!unsigned))
    }

    fn binary(length: u32) -> Self {
        Self::new(Kind::Binary { literal: false }, length)
    }

    pub(super) fn of_column(column: &ColumnDef) -> Option<Self> {
        let fsp = u32::from(column.temporal_fsp);
        let with_fraction = |length| length + if fsp > 0 { fsp + 1 } else { 0 };
        let label = |value: &String| value.chars().count() as u32;
        let shape = match column.col_type {
            ColumnType::TinyInt => Self::integer(3, false),
            ColumnType::TinyIntUnsigned => Self::integer(3, true),
            ColumnType::SmallInt => Self::integer(5, false),
            ColumnType::SmallIntUnsigned => Self::integer(5, true),
            ColumnType::MediumInt => Self::integer(8, false),
            ColumnType::MediumIntUnsigned => Self::integer(8, true),
            ColumnType::Int => Self::integer(10, false),
            ColumnType::IntUnsigned => Self::integer(10, true),
            ColumnType::BigInt => Self::integer(19, false),
            ColumnType::BigIntUnsigned => Self::integer(20, true),
            ColumnType::Bit(bits) => Self::new(Kind::Bits, bits.into()),
            ColumnType::Year => Self::new(Kind::Year, 4),
            ColumnType::Decimal { precision, scale } => Self::new(
                Kind::Decimal {
                    scale: scale.into(),
                },
                precision.into(),
            ),
            ColumnType::Double => Self::new(Kind::Real, 22),
            ColumnType::Float => Self::new(Kind::Real, 12),
            ColumnType::Date => Self::new(Kind::Moment, 10),
            ColumnType::Time => Self::new(Kind::Moment, with_fraction(10)),
            ColumnType::DateTime | ColumnType::Timestamp => {
                Self::new(Kind::Moment, with_fraction(19))
            }
            ColumnType::Char(length) | ColumnType::Varchar(length) => Self::new(Kind::Text, length),
            ColumnType::Text => Self::new(Kind::Text, LONG),
            ColumnType::Binary(length) | ColumnType::VarBinary(length) => Self::binary(length),
            ColumnType::Blob => Self::binary(LONG),
            ColumnType::Enum => {
                let longest = column.enum_values.iter().map(label).max().unwrap_or(0);
                Self::new(Kind::Text, longest)
            }
            ColumnType::Set => {
                let commas = column.enum_values.len().saturating_sub(1) as u32;
                let all: u32 = column.enum_values.iter().map(label).sum();
                Self::new(Kind::Text, all + commas)
            }
            _ => return None,
        };
        Some(Self {
            column: Some(column.clone()),
            is_fixed: matches!(column.col_type, ColumnType::Char(_) | ColumnType::Binary(_)),
            ..shape
        })
    }

    /// The values without the column that they come from.
    fn computed(self) -> Self {
        Self {
            column: None,
            is_fixed: false,
            ..self
        }
    }

    /// As the result of a subquery or a window function, which only knows two sizes of integers.
    fn copied(self) -> Self {
        let kind = match self.kind {
            Kind::Year => Kind::Integer { unsigned: true },
            kind => kind,
        };
        let length = match kind {
            Kind::Integer { .. } if self.length + 1 >= INT_LENGTH => BIGINT_LENGTH,
            _ => self.length,
        };
        Self::new(kind, length)
    }

    fn is_exact_number(&self) -> bool {
        matches!(
            self.kind,
            Kind::Null | Kind::Integer { .. } | Kind::Bits | Kind::Year | Kind::Decimal { .. }
        )
    }

    fn is_unsigned(&self) -> bool {
        matches!(
            self.kind,
            Kind::Integer { unsigned: true } | Kind::Bits | Kind::Year
        )
    }

    /// Digits of a number.
    fn precision(&self) -> u32 {
        match self.kind {
            Kind::Integer { unsigned: false } => self.length.saturating_sub(1).max(1),
            _ => self.length,
        }
    }

    fn scale(&self) -> u32 {
        match self.kind {
            Kind::Decimal { scale } => scale,
            _ => 0,
        }
    }

    /// Whether a function of strings takes the values for binary strings.
    fn is_binary(&self) -> bool {
        matches!(self.kind, Kind::Bits | Kind::Binary { literal: false })
    }

    /// Bytes of a value in a binary string.
    fn byte_length(&self) -> u32 {
        match self.kind {
            Kind::Text => self.length.saturating_mul(CHARACTER_BYTES).min(LONG),
            _ => self.text_length(),
        }
    }

    /// Characters of a value in a string.
    fn text_length(&self) -> u32 {
        match self.kind {
            // A sign and a point.
            Kind::Decimal { scale } => self.length + 1 + u32::from(scale > 0),
            _ => self.length,
        }
    }

    /// The type of a column that keeps these values of `expr`, if `inferred` is of the same kind.
    pub(super) fn column_type(
        &self,
        inferred: ColumnType,
        expr: Option<&ExprKind<'_>>,
    ) -> Option<ColumnType> {
        let is_small = match expr {
            Some(ExprKind::IntLit(_)) => self.length + 1 < INT_LENGTH,
            // The type of the widest argument, which the result has already.
            Some(ExprKind::FuncCall { name, .. })
                if name.eq_ignore_ascii_case("IFNULL")
                    && matches!(self.kind, Kind::Integer { .. }) =>
            {
                return None;
            }
            _ => self.length <= INT_LENGTH,
        };
        let is_binary = matches!(
            inferred,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob
        );
        let is_string = is_binary || inferred.is_text_like();
        match self.kind {
            Kind::Null if inferred == ColumnType::BigInt => Some(ColumnType::VarBinary(0)),
            Kind::Text | Kind::Binary { .. } if self.length == 0 => None,
            Kind::Text if is_string && self.is_fixed => Some(ColumnType::Char(self.length)),
            Kind::Binary { .. } if is_string && self.is_fixed && self.length <= 255 => {
                Some(ColumnType::Binary(self.length))
            }
            Kind::Text if is_string => Some(if self.length <= MAX_CHARACTERS {
                ColumnType::Varchar(self.length)
            } else {
                ColumnType::Text
            }),
            Kind::Binary { .. } if is_string => Some(if self.length <= MAX_BYTES {
                ColumnType::VarBinary(self.length)
            } else {
                ColumnType::Blob
            }),
            Kind::Integer { unsigned } if inferred.is_integer() => Some(match unsigned {
                false if is_small => ColumnType::Int,
                true if is_small => ColumnType::IntUnsigned,
                false => ColumnType::BigInt,
                true => ColumnType::BigIntUnsigned,
            }),
            // Only a column itself keeps the type.
            Kind::Bits if inferred.is_integer() || matches!(inferred, ColumnType::Bit(_)) => {
                Some(if self.length < INT_LENGTH {
                    ColumnType::IntUnsigned
                } else {
                    ColumnType::BigIntUnsigned
                })
            }
            Kind::Year if inferred.is_integer() => Some(ColumnType::Year),
            // The inferred type is that of MySQL but for integers, of which only the shape knows
            // how many digits they have.
            Kind::Decimal { scale } if self.length <= MAX_PRECISION && self.length > 0 => {
                let is_smaller = match inferred {
                    ColumnType::Decimal {
                        precision,
                        scale: digits,
                    } => u32::from(digits) == scale && self.length <= precision.into(),
                    // `GREATEST(b, 1)` with a `BIT` column.
                    _ => inferred.is_integer(),
                };
                is_smaller.then_some(ColumnType::Decimal {
                    precision: self.length as u8,
                    scale: scale as u8,
                })
            }
            _ => None,
        }
    }

    /// The definition of the column that the values are copied from, if `inferred` fits it.
    pub(super) fn copied_column(&self, inferred: ColumnType) -> Option<&ColumnDef> {
        self.column.as_ref().filter(|column| {
            column.col_type == inferred
                || matches!(
                    column.col_type,
                    ColumnType::Enum | ColumnType::Set | ColumnType::Bit(_)
                )
        })
    }
}

/// One of several values, as `COALESCE` and `UNION` give. `None` if the query's result says more.
fn common(shapes: Vec<Option<Shape>>) -> Option<Shape> {
    let shapes = shapes.into_iter().collect::<Option<Vec<_>>>()?;
    let values: Vec<_> = shapes.iter().filter(|s| s.kind != Kind::Null).collect();
    let first = values.first()?;
    let longest = values.iter().map(|s| s.length).max()?;
    let is_string = |s: &&Shape| matches!(s.kind, Kind::Text | Kind::Binary { .. });
    let has_strings = values.iter().any(is_string);
    let has_bits = values.iter().any(|s| s.kind == Kind::Bits);
    let has_moments = values.iter().any(|s| s.kind == Kind::Moment);
    // Bits next to a string or a date are bytes.
    if has_strings || (has_bits && has_moments) {
        let has_text = values.iter().any(|s| s.kind == Kind::Text);
        return Some(joined_with(&values, has_text, |lengths| {
            lengths.max().unwrap_or(0)
        }));
    }
    if !values.iter().all(|s| s.is_exact_number()) {
        return None;
    }
    let is = |kind: Kind| values.iter().all(|s| s.kind == kind);
    if is(Kind::Bits) || is(Kind::Year) {
        return Some(Shape::new(first.kind, longest));
    }
    let bits = values.iter().filter(|s| s.kind == Kind::Bits).count();
    let has_decimal = values
        .iter()
        .any(|s| matches!(s.kind, Kind::Decimal { .. }));
    let unsigned = values.iter().all(|s| s.is_unsigned());
    if bits > 0 && unsigned {
        return Some(Shape::new(Kind::Integer { unsigned }, BIGINT_LENGTH));
    }
    if has_decimal || bits > 0 {
        let scale = values.iter().map(|s| s.scale()).max()?;
        let whole = values.iter().map(|s| s.precision() - s.scale()).max()?;
        return Some(Shape::new(Kind::Decimal { scale }, whole + scale));
    }
    Some(Shape::new(Kind::Integer { unsigned }, longest))
}

/// A string made of `parts`: binary if one of them is, where a literal is none next to text.
/// `length` works out how long it is from the lengths of the parts.
fn joined_with(
    parts: &[&Shape],
    has_text: bool,
    length: impl Fn(&mut dyn Iterator<Item = u32>) -> u32,
) -> Shape {
    let is_literal = |s: &&Shape| s.kind == Kind::Binary { literal: true };
    let is_binary =
        parts.iter().any(|s| s.is_binary()) || (!has_text && parts.iter().any(is_literal));
    if is_binary {
        Shape::binary(length(&mut parts.iter().map(|s| s.byte_length())))
    } else {
        Shape::new(
            Kind::Text,
            length(&mut parts.iter().map(|s| s.text_length())),
        )
    }
}

fn arithmetic(op: BinaryOp, left: &Shape, right: &Shape) -> Option<Shape> {
    if !left.is_exact_number() || !right.is_exact_number() {
        return None;
    }
    let (p1, p2) = (left.precision(), right.precision());
    let (s1, s2) = (left.scale(), right.scale());
    let decimal = |precision: u32, scale: u32| {
        let scale = scale.min(MAX_SCALE);
        Some(Shape::new(Kind::Decimal { scale }, precision))
    };
    if op == BinaryOp::Div {
        return decimal(p1 + DIVISION_DIGITS + s2, s1 + DIVISION_DIGITS);
    }
    let scale = s1.max(s2);
    let precision = match op {
        BinaryOp::Add | BinaryOp::Sub => (p1 - s1).max(p2 - s2) + 1 + scale,
        BinaryOp::Mul => p1 + p2,
        BinaryOp::Mod => p1.max(p2),
        _ => return None,
    };
    if left.kind == Kind::Null || right.kind == Kind::Null {
        return None;
    }
    let is_decimal = |s: &Shape| matches!(s.kind, Kind::Decimal { .. });
    if is_decimal(left) || is_decimal(right) {
        return decimal(precision, if op == BinaryOp::Mul { s1 + s2 } else { scale });
    }
    let unsigned = match op {
        BinaryOp::Mod => left.is_unsigned(),
        _ => left.is_unsigned() || right.is_unsigned(),
    };
    Some(Shape::integer(precision, unsigned))
}

/// Works out the shapes of expressions over `sources`.
pub(super) struct Shapes<'s> {
    pub sources: &'s [Source],
    /// The tables of a subquery.
    pub open: &'s dyn Fn(&QueryBody<'_>) -> Vec<Source>,
}

impl Shapes<'_> {
    /// The names and shapes of the result columns of a query.
    pub(super) fn of_query(
        query: &QueryBody<'_>,
        open: &dyn Fn(&QueryBody<'_>) -> Vec<Source>,
    ) -> Vec<(String, Option<Shape>)> {
        match query {
            QueryBody::Select(select) => {
                let sources = open(query);
                let shapes = Shapes {
                    sources: &sources,
                    open,
                };
                let mut found = Vec::new();
                for item in &select.projection {
                    match item {
                        SelectProjectionItem::Expr { expr, alias, .. } => {
                            let name = match (alias, &expr.kind) {
                                (Some(alias), _) => alias.name.to_string(),
                                (None, ExprKind::Column { column, .. }) => column.name.to_string(),
                                _ => String::new(),
                            };
                            found.push((name, shapes.of(expr)));
                        }
                        SelectProjectionItem::Wildcard { table, .. } => {
                            let named = |source: &&Source| {
                                table
                                    .as_ref()
                                    .is_none_or(|t| source.called.eq_ignore_ascii_case(&t.name))
                            };
                            let columns = sources.iter().filter(named).flat_map(|s| &s.columns);
                            found.extend(columns.cloned());
                        }
                    }
                }
                found
            }
            QueryBody::Union(chain) => {
                let mut columns: Vec<_> = Self::of_query(&chain.first, open)
                    .into_iter()
                    .map(|(name, shape)| (name, vec![shape]))
                    .collect();
                for branch in &chain.branches {
                    let more = Self::of_query(&branch.body, open);
                    if more.len() != columns.len() {
                        return Vec::new();
                    }
                    for (column, (_, shape)) in columns.iter_mut().zip(more) {
                        column.1.push(shape);
                    }
                }
                columns
                    .into_iter()
                    .map(|(name, shapes)| {
                        let mut values = shapes.iter().flatten().filter(|s| s.kind != Kind::Null);
                        let is_fixed = values.all(|s| s.is_fixed);
                        let shape = common(shapes).filter(|s| s.kind != Kind::Bits);
                        (name, shape.map(|s| Shape { is_fixed, ..s }))
                    })
                    .collect()
            }
        }
    }

    fn all(&self, exprs: &[Expr<'_>]) -> Vec<Option<Shape>> {
        exprs.iter().map(|expr| self.of(expr)).collect()
    }

    fn text_of(&self, expr: &Expr<'_>) -> Option<u32> {
        Some(self.of(expr)?.text_length())
    }

    pub(super) fn of(&self, expr: &Expr<'_>) -> Option<Shape> {
        let digits = |text: &str| text.bytes().filter(u8::is_ascii_digit).count() as u32;
        let is_true = Some(Shape::new(Kind::Integer { unsigned: false }, 1));
        match &expr.kind {
            ExprKind::NullLit => Some(Shape::new(Kind::Null, 0)),
            ExprKind::IntLit(n) => Some(Shape::new(
                Kind::Integer { unsigned: false },
                digits(&n.to_string()) + 1,
            )),
            ExprKind::DecLit(text) if !text.contains(['e', 'E']) => {
                let scale = text.split_once('.').map_or(0, |(_, after)| digits(after));
                Some(Shape::new(Kind::Decimal { scale }, digits(text)))
            }
            ExprKind::StrLit(text) => Some(Shape::new(Kind::Text, text.chars().count() as u32)),
            ExprKind::HexLit(bytes) => Some(Shape::new(
                Kind::Binary { literal: true },
                bytes.len() as u32,
            )),
            ExprKind::UnaryBinary(inner) => Some(Shape::binary(self.of(inner)?.byte_length())),
            ExprKind::ConvertUsing { expr, .. } => {
                Some(Shape::new(Kind::Text, self.text_of(expr)?))
            }
            ExprKind::BoolLit(_)
            | ExprKind::Not(_)
            | ExprKind::IsNull { .. }
            | ExprKind::Between { .. }
            | ExprKind::InList { .. }
            | ExprKind::Like { .. }
            | ExprKind::Regexp { .. }
            | ExprKind::Exists { .. }
            | ExprKind::InSubquery { .. }
            | ExprKind::QuantifiedSubquery { .. } => is_true,
            ExprKind::Column { table, column, .. } => {
                let mut found = self
                    .sources
                    .iter()
                    .filter(|source| {
                        let named = |t: &Ident<'_>| source.called.eq_ignore_ascii_case(&t.name);
                        table.as_ref().is_none_or(named)
                    })
                    .filter_map(|source| {
                        source
                            .columns
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case(&column.name))
                    });
                found.next()?.1.clone()
            }
            ExprKind::UnaryPos(inner) => self.of(inner),
            ExprKind::Collate { expr: inner, .. } => {
                Some(Shape::new(Kind::Text, self.text_of(inner)?))
            }
            ExprKind::UnaryNeg(inner) => {
                let shape = self.of(inner)?;
                match shape.kind {
                    Kind::Integer { .. } | Kind::Bits | Kind::Year => {
                        Some(Shape::integer(shape.precision(), false))
                    }
                    Kind::Decimal { .. } => Some(shape.computed()),
                    _ => None,
                }
            }
            ExprKind::Binary { op, left, right } => match op {
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
                    arithmetic(*op, &self.of(left)?, &self.of(right)?)
                }
                _ => is_true,
            },
            ExprKind::Case {
                when_clauses,
                else_expr,
                ..
            } => {
                let results = when_clauses.iter().map(|(_, result)| self.of(result));
                common(
                    results
                        .chain(else_expr.iter().map(|e| self.of(e)))
                        .collect(),
                )
            }
            ExprKind::Cast { expr, target } => match target {
                CastType::Char(Some(length)) => Some(Shape::new(Kind::Text, *length)),
                CastType::Binary(Some(length)) => Some(Shape::binary(*length)),
                CastType::Binary(None) => Some(Shape::binary(self.of(expr)?.byte_length())),
                CastType::Char(None) => Some(Shape::new(Kind::Text, self.text_of(expr)?)),
                CastType::Signed => Some(Shape::integer(19, false)),
                CastType::Unsigned => Some(Shape::integer(20, true)),
                CastType::Decimal { precision, scale } => Some(Shape::new(
                    Kind::Decimal {
                        scale: (*scale).into(),
                    },
                    (*precision).into(),
                )),
                _ => None,
            },
            ExprKind::ScalarSubquery(query) => match &Self::of_query(query, self.open)[..] {
                [(_, Some(shape))] => Some(shape.clone().copied()),
                _ => None,
            },
            ExprKind::Aggregate { func, args, .. } => self.of_aggregate(*func, args, false),
            ExprKind::Window { func, args, .. } => match func {
                WindowFunc::Lag
                | WindowFunc::Lead
                | WindowFunc::FirstValue
                | WindowFunc::LastValue
                | WindowFunc::NthValue => Some(self.of(args.first()?)?.copied()),
                WindowFunc::RowNumber
                | WindowFunc::Rank
                | WindowFunc::DenseRank
                | WindowFunc::Ntile => Some(Shape::integer(20, true)),
                WindowFunc::Min => self.of_aggregate(AggFunc::Min, args, true),
                WindowFunc::Max => self.of_aggregate(AggFunc::Max, args, true),
                WindowFunc::Sum => self.of_aggregate(AggFunc::Sum, args, true),
                WindowFunc::Avg => self.of_aggregate(AggFunc::Avg, args, true),
                _ => None,
            },
            ExprKind::FuncCall { name, args } => self.of_call(name, args),
            _ => None,
        }
    }

    fn of_aggregate(&self, func: AggFunc, args: &[Expr<'_>], windowed: bool) -> Option<Shape> {
        match func {
            AggFunc::CountStar | AggFunc::Count => Some(Shape::integer(20, false)),
            AggFunc::Min | AggFunc::Max => {
                let shape = self.of(args.first()?)?;
                Some(match shape.column {
                    Some(_) if !windowed => shape,
                    // An `INT` is only known of a column.
                    _ if !windowed && matches!(shape.kind, Kind::Integer { .. }) => Shape {
                        length: BIGINT_LENGTH,
                        ..shape.computed()
                    },
                    _ => shape.copied(),
                })
            }
            AggFunc::Sum | AggFunc::Avg => {
                let shape = self.of(args.first()?)?;
                if !shape.is_exact_number() || shape.kind == Kind::Null {
                    return None;
                }
                let (precision, scale) = match func {
                    AggFunc::Sum => (shape.precision() + 22, shape.scale()),
                    _ => (
                        shape.precision() + DIVISION_DIGITS,
                        shape.scale() + DIVISION_DIGITS,
                    ),
                };
                Some(Shape::new(
                    Kind::Decimal { scale },
                    precision.min(MAX_PRECISION),
                ))
            }
            _ => None,
        }
    }

    fn of_call(&self, name: &str, args: &[Expr<'_>]) -> Option<Shape> {
        let name = name.to_ascii_uppercase();
        let first = || self.of(args.first()?);
        let constant = |i: usize| match args.get(i).map(|e| &e.kind) {
            Some(ExprKind::IntLit(n)) => i64::try_from(*n).ok(),
            Some(ExprKind::UnaryNeg(inner)) => match &inner.kind {
                ExprKind::IntLit(n) => Some(-i64::try_from(*n).ok()?),
                _ => None,
            },
            _ => None,
        };
        let text = |length: u32| Some(Shape::new(Kind::Text, length));
        // A string of this length that is binary if the first argument is.
        let like_first = |length: &dyn Fn(u32) -> Option<u32>| {
            let first = first()?;
            if first.is_binary() {
                Some(Shape::binary(length(first.byte_length())?))
            } else {
                text(length(first.text_length())?)
            }
        };
        let joined = |length: &dyn Fn(&mut dyn Iterator<Item = u32>) -> u32| {
            let parts = self.all(args).into_iter().collect::<Option<Vec<_>>>()?;
            let has_text = parts.iter().any(|s| s.kind == Kind::Text);
            let parts: Vec<_> = parts.iter().collect();
            Some(joined_with(&parts, has_text, length))
        };
        let at_most =
            |length: u32, i: usize| constant(i).map_or(length, |n| length.min(n.max(0) as u32));
        match name.as_str() {
            "COALESCE" | "GREATEST" | "LEAST" => Some(common(self.all(args))?.computed()),
            "IFNULL" => {
                let shape = common(self.all(args))?;
                match shape.kind {
                    // Integers keep the size of their type, which the query's result has.
                    Kind::Integer { unsigned } => Some(Shape::integer(19, unsigned)),
                    Kind::Bits | Kind::Year => None,
                    _ => Some(shape),
                }
            }
            "IF" => common(self.all(args.get(1..)?)),
            "NULLIF" => Some(first()?.computed()).filter(|s| s.kind != Kind::Year),
            "ELT" => common(self.all(args.get(1..)?))
                .filter(|s| matches!(s.kind, Kind::Text | Kind::Binary { .. })),
            "DIV" => {
                let [left, right] = &self.all(args)[..] else {
                    return None;
                };
                let (left, right) = (left.as_ref()?, right.as_ref()?);
                if !left.is_exact_number() || !right.is_exact_number() {
                    return None;
                }
                let unsigned = left.is_unsigned() || right.is_unsigned();
                Some(Shape::integer(left.precision() - left.scale(), unsigned))
            }
            "ABS" => {
                let shape = first()?;
                let unsigned = shape.is_unsigned();
                match shape.kind {
                    Kind::Integer { .. } | Kind::Bits => {
                        Some(Shape::integer(shape.precision(), unsigned))
                    }
                    Kind::Decimal { .. } => Some(shape.computed()),
                    _ => None,
                }
            }
            "ROUND" | "TRUNCATE" => {
                let shape = first()?;
                let Kind::Decimal { scale } = shape.kind else {
                    return None;
                };
                let to = match args.get(1) {
                    None => 0,
                    Some(_) => constant(1)?.clamp(0, scale.into()) as u32,
                };
                let carry = u32::from(to < scale && name == "ROUND");
                let digits = shape.length - scale + to + carry;
                Some(Shape::new(Kind::Decimal { scale: to }, digits.max(1)))
            }
            "YEAR" => Some(Shape::new(Kind::Year, 4)),
            "CRC32" => Some(Shape::integer(10, true)),
            "LENGTH" | "OCTET_LENGTH" | "CHAR_LENGTH" | "CHARACTER_LENGTH" | "BIT_LENGTH"
            | "LOCATE" | "INSTR" | "POSITION" | "ASCII" | "ORD" | "STRCMP" | "FIELD"
            | "FIND_IN_SET" | "INTERVAL" | "MONTH" | "DAY" | "DAYOFMONTH" | "DAYOFWEEK"
            | "DAYOFYEAR" | "WEEKDAY" | "WEEK" | "WEEKOFYEAR" | "YEARWEEK" | "QUARTER" | "HOUR"
            | "MINUTE" | "SECOND" | "DATEDIFF" | "TO_DAYS" | "TIME_TO_SEC" | "EXTRACT" => {
                Some(Shape::integer(9, false))
            }
            "XOR" | "ISNULL" | "IS TRUE" | "IS FALSE" => {
                Some(Shape::new(Kind::Integer { unsigned: false }, 1))
            }
            "CONCAT" => joined(&|lengths| lengths.fold(0, |sum, n| (sum + n).min(LONG))),
            "CONCAT_WS" => joined(&|lengths| {
                let separator = lengths.next().unwrap_or(0);
                let between = args.len().saturating_sub(2) as u32;
                let values = lengths.fold(0, |sum, n| (sum + n).min(LONG));
                values.saturating_add(separator.saturating_mul(between))
            }),
            "UPPER" | "UCASE" | "LOWER" | "LCASE" | "TRIM" | "LTRIM" | "RTRIM" | "REVERSE"
            | "SUBSTRING_INDEX" => like_first(&Some),
            "LEFT" | "RIGHT" => like_first(&|whole| Some(at_most(whole, 1))),
            "SUBSTRING" | "SUBSTR" | "MID" => like_first(&|whole| {
                let rest = match constant(1) {
                    Some(from @ 1..) => whole.saturating_sub((from - 1).min(whole.into()) as u32),
                    Some(from) => whole.min(from.unsigned_abs() as u32),
                    None => whole,
                };
                Some(at_most(rest, 2))
            }),
            "LPAD" | "RPAD" => match constant(1) {
                Some(length) => like_first(&|_| u32::try_from(length).ok()),
                None => like_first(&|_| Some(LONG)),
            },
            // MySQL counts on a replacement of at least two characters for each one.
            "REPLACE" => joined(&|lengths| {
                let whole = lengths.next().unwrap_or(0);
                let more = lengths.nth(1).unwrap_or(0).saturating_sub(2);
                whole.saturating_mul(more.saturating_add(1)).min(LONG)
            }),
            "INSERT" => {
                let parts = [first()?, self.of(args.get(3)?)?];
                let is_text = parts.iter().any(|s| s.kind == Kind::Text);
                Some(joined_with(&[&parts[0], &parts[1]], is_text, |lengths| {
                    lengths.sum()
                }))
            }
            "HEX" => {
                let shape = first()?;
                text(match shape.kind {
                    Kind::Text | Kind::Binary { .. } | Kind::Moment => {
                        shape.byte_length().saturating_mul(2)
                    }
                    _ => 16,
                })
            }
            "UNHEX" => Some(Shape::binary(first()?.byte_length().div_ceil(2))),
            _ => None,
        }
    }
}
