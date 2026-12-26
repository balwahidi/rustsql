//! Stored expressions whose value depends on the current day: a `TIME` that is read as a date is
//! that time of today, as in `CAST(LEAST(d, tm) AS DATETIME)`.
//!
//! The keys of an index on such an expression have to stay the same, or a row could not be removed
//! from it on another day. So they are made with one fixed day, and no query reads the index:
//! it would look for the values of today. A unique index still tells the values of two rows apart,
//! which MySQL 8.4 does only for rows that are written on the same day.
//!
//! Unique keys whose equality could change with the day are rejected.
//! A conservative classification can also disable an otherwise usable index.

use super::stored_exprs::{context, parsed, row_scope};
use super::*;

/// The `NOW()` that index keys are made with: 2000-01-01, far from the ends of all date types.
pub(super) const KEY_NOW_US: i64 = 946_684_800_000_000;

/// Changing the day preserves equality for a direct TIME to DATETIME cast,
/// but can merge or split keys in e.g. LEAST(CAST(tm AS DATETIME), d).
pub(crate) fn check_unique_day_key(schema: &TableSchema, index: &IndexDef) -> Result<(), SqlError> {
    if !index.unique {
        return Ok(());
    }
    for part in &index.key_parts {
        let (sql, ty) = match part {
            IndexKeyPart::Column { col_idx, .. } => {
                let col = &schema.columns[*col_idx];
                let Some(generated) = col.generated.as_ref().filter(|_| col.is_virtual()) else {
                    continue;
                };
                (&generated.expr_sql, col.col_type)
            }
            IndexKeyPart::Expr {
                expr_sql,
                inferred_type,
                ..
            } => (expr_sql, *inferred_type),
        };
        if !stored_reads_today(schema, sql, ty) {
            continue;
        }
        if ty == ColumnType::DateTime
            && let Ok(expr) = parsed(sql)
            && let ExprKind::Cast {
                expr,
                target: CastType::DateTime(_),
            } = &expr.kind
            && let ExprKind::Column { column, .. } = &expr.kind
            && let Some((_, col)) = schema.find_column(&column.name)
            && col.col_type == ColumnType::Time
            && !col.is_virtual()
        {
            continue;
        }
        return Err(SqlError::unsupported(
            format!("Unique index '{}' depends on the current day", index.name),
            None,
        ));
    }
    Ok(())
}

/// Whether the value of the stored expression `sql` can be another one on another day.
pub(super) fn reads_today(schema: &TableSchema, sql: &str) -> bool {
    if !may_hold_a_time(schema, sql) {
        return false;
    }
    let Ok(expr) = parsed(sql) else {
        return true;
    };
    let config = super::stored_exprs::config();
    let walk = Walk {
        schema,
        scope: row_scope(None, schema, None),
        ctx: context(&config),
    };
    walk.depends(&expr)
}

/// The same for the generated column at `at`.
pub(super) fn column_reads_today(schema: &TableSchema, at: usize) -> bool {
    let column = &schema.columns[at];
    column
        .generated
        .as_ref()
        .is_some_and(|generated| stored_reads_today(schema, &generated.expr_sql, column.col_type))
}

/// Whether the values of `sql`, kept as `col_type`, depend on the current day: a `TIME` that is
/// stored as a date or a year is read as one.
pub(super) fn stored_reads_today(schema: &TableSchema, sql: &str, col_type: ColumnType) -> bool {
    if !may_hold_a_time(schema, sql) {
        return false;
    }
    if reads_today(schema, sql) {
        return true;
    }
    let holds_a_date = matches!(
        col_type,
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Year
    );
    holds_a_date
        && parsed(sql).map_or(true, |expr| {
            let config = super::stored_exprs::config();
            let walk = Walk {
                schema,
                scope: row_scope(None, schema, None),
                ctx: context(&config),
            };
            walk.carries(&expr)
        })
}

/// An expression may get a TIME indirectly through another virtual column.
fn may_hold_a_time(schema: &TableSchema, sql: &str) -> bool {
    let mentions_time = |sql: &str| {
        sql.as_bytes()
            .windows(4)
            .any(|w| w.eq_ignore_ascii_case(b"time"))
    };
    mentions_time(sql)
        || schema.columns.iter().any(|c| {
            c.col_type == ColumnType::Time
                || c.is_virtual()
                    && c.generated
                        .as_ref()
                        .is_some_and(|g| mentions_time(&g.expr_sql))
        })
}

struct Walk<'s> {
    schema: &'s TableSchema,
    scope: std::rc::Rc<QueryScope>,
    ctx: EvalCtx<'s>,
}

impl Walk<'_> {
    fn type_of(&self, expr: &Expr<'_>) -> Option<ColumnType> {
        let scope = Some(&*self.scope);
        infer_expr_type(expr, scope, None, None, None, self.ctx, &[], 0)
            .ok()
            .map(|(found, _)| found)
    }

    fn column(&self, expr: &Expr<'_>) -> Option<usize> {
        let ExprKind::Column { column, .. } = &expr.kind else {
            return None;
        };
        let columns = self.schema.columns.iter();
        columns
            .enumerate()
            .find(|(_, c)| c.name.eq_ignore_ascii_case(&column.name))
            .map(|(at, _)| at)
    }

    /// Whether the value can be a `TIME`, also one that a choice passes on.
    fn carries(&self, expr: &Expr<'_>) -> bool {
        if let ExprKind::UnaryPos(operand) = &expr.kind {
            return self.carries(operand);
        }
        self.type_of(expr).is_none_or(|t| t == ColumnType::Time)
            || chosen(expr).is_some_and(|values| values.iter().any(|v| self.carries(v)))
    }

    /// Whether all of `operands` are times or numbers, which read a `TIME` as a time.
    fn are_times(&self, operands: &[&Expr<'_>]) -> bool {
        operands.iter().all(|operand| {
            matches!(operand.kind, ExprKind::NullLit)
                || (self.type_of(operand)).is_some_and(|t| t == ColumnType::Time || t.is_number())
        })
    }

    fn depends(&self, expr: &Expr<'_>) -> bool {
        // A virtual column is computed again whenever the row is read.
        if let Some(at) = self.column(expr) {
            return self.schema.columns[at].is_virtual() && column_reads_today(self.schema, at);
        }
        let mut depends = false;
        let mut reads_a_time = false;
        scan::for_each_operand(expr, &mut |e| {
            depends = depends || self.depends(e);
            reads_a_time = reads_a_time || self.carries(e);
        });
        depends || (reads_a_time && !self.keeps_times(expr))
    }

    /// Whether `expr`, one of whose operands is a `TIME`, reads it as a time and not as a date.
    fn keeps_times(&self, expr: &Expr<'_>) -> bool {
        match &expr.kind {
            ExprKind::UnaryPos(_)
            | ExprKind::UnaryNeg(_)
            | ExprKind::UnaryBinary(_)
            | ExprKind::Not(_)
            | ExprKind::IsNull { .. }
            | ExprKind::Like { .. }
            | ExprKind::Regexp { .. }
            | ExprKind::Collate { .. }
            | ExprKind::ConvertUsing { .. } => true,
            ExprKind::Binary { op, left, right } => match op {
                BinaryOp::Eq
                | BinaryOp::NullSafeEq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq => self.are_times(&[left, right]),
                _ => true,
            },
            ExprKind::Between {
                expr, low, high, ..
            } => self.are_times(&[expr, low, high]),
            ExprKind::InList { expr, list, .. } => {
                let all: Vec<_> = std::iter::once(&**expr).chain(list).collect();
                self.are_times(&all)
            }
            ExprKind::Case {
                operand,
                when_clauses,
                ..
            } => {
                let compared = operand.as_deref().is_none_or(|operand| {
                    let whens = when_clauses.iter().map(|(when, _)| when);
                    let all: Vec<_> = std::iter::once(operand).chain(whens).collect();
                    self.are_times(&all)
                });
                compared && chosen(expr).is_some_and(|values| self.are_times(&values))
            }
            ExprKind::Cast { target, .. } => !matches!(
                target,
                CastType::Date | CastType::DateTime(_) | CastType::Year
            ),
            ExprKind::DateAddSub { unit, .. } => matches!(
                unit,
                IntervalUnit::Microsecond
                    | IntervalUnit::Second
                    | IntervalUnit::Minute
                    | IntervalUnit::Hour
                    | IntervalUnit::HourMinute
                    | IntervalUnit::HourSecond
                    | IntervalUnit::HourMicrosecond
                    | IntervalUnit::MinuteSecond
                    | IntervalUnit::MinuteMicrosecond
                    | IntervalUnit::SecondMicrosecond
            ),
            ExprKind::FuncCall { name, .. } => match chosen(expr) {
                Some(values) => self.are_times(&values),
                None => TIME_FUNCTIONS
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known)),
            },
            _ => false,
        }
    }
}

/// The arguments that `IF`, `CASE` and the like give as their value.
fn chosen<'x, 'e>(expr: &'x Expr<'e>) -> Option<Vec<&'x Expr<'e>>> {
    Some(match &expr.kind {
        ExprKind::Case {
            when_clauses,
            else_expr,
            ..
        } => (when_clauses.iter().map(|(_, then)| then))
            .chain(else_expr.as_deref())
            .collect(),
        ExprKind::FuncCall { name, args } => {
            let skipped = if name.eq_ignore_ascii_case("IF") {
                1
            } else if ["COALESCE", "IFNULL", "NULLIF", "GREATEST", "LEAST"]
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known))
            {
                0
            } else {
                return None;
            };
            args.iter().skip(skipped).collect()
        }
        _ => return None,
    })
}

/// Functions that read a `TIME` as a time, a number or a string.
const TIME_FUNCTIONS: [&str; 33] = [
    "ABS",
    "ADDTIME",
    "ASCII",
    "CEIL",
    "CEILING",
    "CHAR_LENGTH",
    "CONCAT",
    "CONCAT_WS",
    "CRC32",
    "FLOOR",
    "HEX",
    "HOUR",
    "ISNULL",
    "LEFT",
    "LENGTH",
    "LOWER",
    "LPAD",
    "MD5",
    "MICROSECOND",
    "MINUTE",
    "RIGHT",
    "ROUND",
    "RPAD",
    "SECOND",
    "SUBSTR",
    "SUBSTRING",
    "SUBTIME",
    "TIME",
    "TIMEDIFF",
    "TIME_FORMAT",
    "TIME_TO_SEC",
    "TRUNCATE",
    "UPPER",
];
