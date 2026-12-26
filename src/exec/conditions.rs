//! Which terms of a condition are evaluated, and in which order.
//!
//! A term that MySQL does not evaluate for a row cannot fail a statement that writes, so it has to
//! be left out here too. As in MySQL, constant terms come first, then the columns of a term list
//! that must equal a constant or another column, then the other terms in the order of the statement.

use super::*;

/// When a term of an `AND` is evaluated.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Turn {
    Constant,
    Equality,
    TemporalEquality,
    Other,
}

/// The values that a condition is evaluated with, but for the subqueries.
#[derive(Clone, Copy)]
pub(super) struct Conditions<'c, 'q> {
    pub(super) scope: Option<&'c QueryScope>,
    pub(super) aliases: Option<&'c AliasMap<'q>>,
    pub(super) ctx: EvalCtx<'c>,
    pub(super) params: &'c [Value],
    pub(super) context: &'c str,
}

impl Conditions<'_, '_> {
    /// Whether `expr` is true for the row of `src`. The terms after one that is not true, also if
    /// it is `NULL`, are not evaluated.
    pub(super) fn are_met(
        &self,
        expr: &Expr<'_>,
        src: EvalSource<'_>,
        mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
    ) -> Result<bool, SqlError> {
        self.is_met(expr, &mut |term| {
            eval_bool_with_upsert(
                term,
                self.scope,
                src,
                self.aliases,
                self.ctx,
                self.params,
                self.context,
                None,
                subq.as_deref_mut(),
            )
        })
    }

    fn is_met(
        &self,
        expr: &Expr<'_>,
        eval: &mut dyn FnMut(&Expr<'_>) -> Result<TriBool, SqlError>,
    ) -> Result<bool, SqlError> {
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::And, ..
            } => {
                let turns = self.turns(expr);
                for turn in [
                    Turn::Constant,
                    Turn::Equality,
                    Turn::TemporalEquality,
                    Turn::Other,
                ] {
                    if turns[turn as usize] && !self.terms_are_met(expr, turn, eval)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            ExprKind::Binary {
                op: BinaryOp::Or,
                left,
                right,
            } => {
                let (first, second) = constant_first(left, right);
                Ok(self.is_met(first, eval)? || self.is_met(second, eval)?)
            }
            _ => Ok(eval(expr)?.is_true()),
        }
    }

    /// Evaluates the terms of an `AND` that have their `turn`.
    fn terms_are_met(
        &self,
        expr: &Expr<'_>,
        turn: Turn,
        eval: &mut dyn FnMut(&Expr<'_>) -> Result<TriBool, SqlError>,
    ) -> Result<bool, SqlError> {
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::And,
                left,
                right,
            } => {
                let (first, second) = if turn == Turn::TemporalEquality {
                    (right, left)
                } else {
                    (left, right)
                };
                Ok(self.terms_are_met(first, turn, eval)?
                    && self.terms_are_met(second, turn, eval)?)
            }
            _ => Ok(self.turn(expr) != turn || self.is_met(expr, eval)?),
        }
    }

    pub(super) fn has_temporal_equality(&self, expr: &Expr<'_>) -> bool {
        self.turns(expr)[Turn::TemporalEquality as usize]
    }

    /// The turns that occur in an `AND`.
    fn turns(&self, expr: &Expr<'_>) -> [bool; 4] {
        let mut turns = [false; 4];
        let mut rest = vec![expr];
        while let Some(term) = rest.pop() {
            match &term.kind {
                ExprKind::Binary {
                    op: BinaryOp::And,
                    left,
                    right,
                } => rest.extend([&**left, &**right]),
                _ => turns[self.turn(term) as usize] = true,
            }
        }
        turns
    }

    /// Puts the terms of an `AND` into the order that they are evaluated in.
    pub(super) fn sort_terms(&self, terms: &mut [&Expr<'_>]) {
        terms.sort_by_cached_key(|term| self.turn(term));
        if self.params.is_empty() || !self.ctx.config.functions.strict_writes() {
            return;
        }
        let first = terms.partition_point(|term| self.turn(term) < Turn::TemporalEquality);
        let last = terms.partition_point(|term| self.turn(term) <= Turn::TemporalEquality);
        terms[first..last].reverse();
    }

    fn turn(&self, term: &Expr<'_>) -> Turn {
        if expr_is_deterministic_const(term) {
            return Turn::Constant;
        }
        match &term.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } if self.is_plain_equality(left, right) || self.is_plain_equality(right, left) => {
                Turn::Equality
            }
            // MySQL evaluates column-to-parameter date equalities before
            // computed predicates, in reverse order for both AND and row equality.
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } if [(left, right), (right, left)]
                .into_iter()
                .any(|(column, param)| {
                    matches!(param.kind, ExprKind::Placeholder(_))
                        && self.ctx.config.functions.strict_writes()
                        && self.column(column).is_some_and(|(_, c)| {
                            matches!(
                                c.col_type,
                                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                            )
                        })
                }) =>
            {
                Turn::TemporalEquality
            }
            // `NULL` in a column that cannot hold it.
            ExprKind::IsNull { expr, .. }
                if self.column(expr).is_some_and(|(table, column)| {
                    column.not_null && !table.nullable_from_join
                }) =>
            {
                Turn::Constant
            }
            _ => Turn::Other,
        }
    }

    /// Whether `left` is a column and `right` one of the same type, or a constant that needs no
    /// conversion.
    fn is_plain_equality(&self, left: &Expr<'_>, right: &Expr<'_>) -> bool {
        let is_constant = match &right.kind {
            ExprKind::Column { .. } => false,
            ExprKind::IntLit(_)
            | ExprKind::BoolLit(_)
            | ExprKind::StrLit(_)
            | ExprKind::Placeholder(_)
            | ExprKind::UnaryNeg(_)
            | ExprKind::Binary { .. } => true,
            _ => return false,
        };
        let Some((_, column)) = self.column(left) else {
            return false;
        };
        let is_text = |col: ColumnType| {
            matches!(
                col,
                ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
            )
        };
        if !is_constant {
            return self.column(right).is_some_and(|(_, other)| {
                let (a, b) = (column.col_type, other.col_type);
                a == b && !a.is_text_like()
                    || a.is_integer() && b.is_integer()
                    || is_text(a) && is_text(b) && column.collation == other.collation
            });
        }
        match &right.kind {
            ExprKind::StrLit(_) => {
                is_text(column.col_type)
                    || matches!(
                        column.col_type,
                        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                    )
            }
            ExprKind::Placeholder(i) => match self.params.get(*i) {
                Some(Value::Text(_)) => is_text(column.col_type),
                Some(value) => column.col_type.is_integer() && value.as_i64().is_some(),
                None => false,
            },
            _ => column.col_type.is_integer() && is_integer_constant(right),
        }
    }

    fn column(&self, expr: &Expr<'_>) -> Option<(&BoundTable, &ColumnDef)> {
        let ExprKind::Column {
            schema,
            table,
            column,
        } = &expr.kind
        else {
            return None;
        };
        let scope = self.scope?;
        let (table_idx, column_idx, _) = scope
            .resolve_column(schema.as_deref(), table.as_ref(), column, self.context)
            .ok()?;
        let table = &scope.tables[table_idx];
        Some((table, &table.schema.columns[column_idx]))
    }
}

/// The range that a column of integers has to be in.
struct IntRange {
    column: usize,
    low: i128,
    high: i128,
}

/// A condition that only compares columns of integers with constants, so that it can be decided
/// without evaluating its expressions for each row.
pub(super) struct IntRanges(Vec<IntRange>);

impl IntRanges {
    /// Whether the row meets the condition, or `None` if that takes the expression, as for `NULL`.
    pub(super) fn are_met(&self, row: &[Value]) -> Option<bool> {
        let mut is_met = true;
        for range in &self.0 {
            let value = match *row.get(range.column)? {
                Value::TinyInt(n) => i128::from(n),
                Value::SmallInt(n) => i128::from(n),
                Value::Int(n) => i128::from(n),
                Value::BigInt(n) => i128::from(n),
                Value::UInt(n) => i128::from(n),
                _ => return None,
            };
            is_met &= range.low <= value && value <= range.high;
        }
        Some(is_met)
    }
}

impl Conditions<'_, '_> {
    /// `expr` as ranges of the columns of a single table, if it is nothing else.
    pub(super) fn int_ranges(&self, expr: &Expr<'_>) -> Option<IntRanges> {
        let mut ranges = Vec::new();
        self.add_int_ranges(expr, &mut ranges)?;
        Some(IntRanges(ranges))
    }

    fn add_int_ranges(&self, expr: &Expr<'_>, ranges: &mut Vec<IntRange>) -> Option<()> {
        let (column, low, high) = match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::And,
                left,
                right,
            } => {
                self.add_int_ranges(left, ranges)?;
                return self.add_int_ranges(right, ranges);
            }
            ExprKind::Binary { op, left, right } => {
                let n = self.int_constant(right)?;
                let (low, high) = match op {
                    BinaryOp::Eq => (n, n),
                    BinaryOp::Lt => (i128::MIN, n - 1),
                    BinaryOp::LtEq => (i128::MIN, n),
                    BinaryOp::Gt => (n + 1, i128::MAX),
                    BinaryOp::GtEq => (n, i128::MAX),
                    _ => return None,
                };
                (left, low, high)
            }
            ExprKind::Between {
                expr,
                low,
                high,
                negated: false,
            } => (expr, self.int_constant(low)?, self.int_constant(high)?),
            _ => return None,
        };
        let (_, def) = self.column(column)?;
        let columns = &self.scope?.tables.first()?.schema.columns;
        let column = columns.iter().position(|c| std::ptr::eq(c, def))?;
        // How a negative number compares with an unsigned one is left to the expression.
        let is_plain = def.col_type.is_integer() && !def.col_type.is_unsigned();
        is_plain.then(|| ranges.push(IntRange { column, low, high }))
    }

    /// The value of a constant that fits into a `BIGINT`.
    fn int_constant(&self, expr: &Expr<'_>) -> Option<i128> {
        let n = match &expr.kind {
            ExprKind::IntLit(n) => *n,
            ExprKind::UnaryNeg(inner) => match inner.kind {
                ExprKind::IntLit(n) => n.checked_neg()?,
                _ => return None,
            },
            ExprKind::Placeholder(i) => match self.params.get(*i)? {
                Value::Int(n) => i128::from(*n),
                Value::BigInt(n) => i128::from(*n),
                _ => return None,
            },
            _ => return None,
        };
        i64::try_from(n).is_ok().then_some(n)
    }
}

fn is_integer_constant(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::IntLit(_) | ExprKind::BoolLit(_) => true,
        ExprKind::UnaryNeg(e) => is_integer_constant(e),
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul,
            left,
            right,
        } => is_integer_constant(left) && is_integer_constant(right),
        _ => false,
    }
}

/// The operands of an `AND` or `OR`, a constant one first if there is one: a constant that decides
/// the result keeps the other operand from being evaluated.
pub(super) fn constant_first<'x, 'e>(
    left: &'x Expr<'e>,
    right: &'x Expr<'e>,
) -> (&'x Expr<'e>, &'x Expr<'e>) {
    if expr_is_deterministic_const(right) && !expr_is_deterministic_const(left) {
        (right, left)
    } else {
        (left, right)
    }
}

/// What decides whether `expr` is `NULL`: the operands of a comparison, which MySQL does not
/// compare for that, or the expression itself.
pub(super) fn nullable_parts<'x, 'e>(expr: &'x Expr<'e>) -> [Option<&'x Expr<'e>>; 2] {
    match &expr.kind {
        ExprKind::Binary {
            op:
                BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq,
            left,
            right,
        } => [Some(left), Some(right)],
        _ => [Some(expr), None],
    }
}
