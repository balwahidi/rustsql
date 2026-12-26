//! What a `YEAR` column makes of a date or time: its year, its digits or its text, which depends on
//! where the value comes from.

use super::{ColumnMeta, EvalValue, QueryBody, SelectProjectionItem, convert, temporal_text};
use super::{expr_has_window, value_to_eval};
use crate::ast::{AggFunc, Expr, ExprKind, SelectStmt};
use crate::types::Value;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    /// A column is copied as the number of its digits: `00:20:12` is the year 2012.
    Column,
    /// `IF`, `MAX` and the like, and a subquery, give the text.
    Choice,
    /// The function gives a moment, of which the year is taken. A time is one of today.
    Moment,
    /// A column of a derived table, which may be any of these.
    Unknown,
}

impl Source {
    pub(super) fn of(expr: &Expr<'_>) -> Self {
        match &expr.kind {
            ExprKind::Column { .. } => Self::Column,
            ExprKind::UnaryPos(operand) => Self::of(operand),
            ExprKind::Case { .. }
            | ExprKind::ScalarSubquery(_)
            | ExprKind::Aggregate {
                func: AggFunc::Min | AggFunc::Max,
                ..
            } => Self::Choice,
            ExprKind::FuncCall { name, .. }
                if [
                    "IF",
                    "IFNULL",
                    "NULLIF",
                    "COALESCE",
                    "GREATEST",
                    "LEAST",
                    "ANY_VALUE",
                ]
                .iter()
                .any(|choice| name.eq_ignore_ascii_case(choice)) =>
            {
                Self::Choice
            }
            _ => Self::Moment,
        }
    }

    /// The source of the result column at `index` of a query.
    pub(super) fn of_result(query: &QueryBody<'_>, index: usize, column: &ColumnMeta) -> Self {
        let QueryBody::Select(select) = query else {
            return Self::Column;
        };
        let has_wildcard = select
            .projection
            .iter()
            .any(|item| !matches!(item, SelectProjectionItem::Expr { .. }));
        match select.projection.get(index) {
            Some(SelectProjectionItem::Expr { expr, .. })
                if !has_wildcard && !matches!(expr.kind, ExprKind::Column { .. }) =>
            {
                if is_materialized(select) {
                    Self::Column
                } else {
                    Self::of(expr)
                }
            }
            _ if column.schema.as_deref().is_some_and(|db| !db.is_empty()) => Self::Column,
            _ => Self::Unknown,
        }
    }

    /// `value` as a `YEAR` column takes it.
    pub(super) fn convert<'a>(self, value: EvalValue<'a>) -> EvalValue<'a> {
        match (&value, self) {
            (EvalValue::Date(_) | EvalValue::DateTime(_), Self::Column)
            | (EvalValue::Time(_), Self::Column | Self::Unknown) => {
                convert::temporal_number(&value)
            }
            (EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_), Self::Choice) => {
                EvalValue::Text(temporal_text(&value, 0).into())
            }
            (EvalValue::Time(_), Self::Moment) => {
                EvalValue::DateTime(crate::stmt_env::get().now_us)
            }
            _ => value,
        }
    }

    pub(super) fn convert_value(self, value: &mut Value) {
        *value = match self.convert(value_to_eval(value)) {
            EvalValue::Int(n) => Value::BigInt(n as i64),
            EvalValue::Decimal(n) => Value::Decimal(n),
            EvalValue::Text(text) => Value::Text(text.into_owned()),
            EvalValue::DateTime(us) => Value::DateTime(us),
            _ => return,
        };
    }
}

/// Whether the results of a query are columns of a temporary table before they are stored.
fn is_materialized(select: &SelectStmt<'_>) -> bool {
    select.distinct
        || !select.group_by.is_empty()
        || select.projection.iter().any(
            |item| matches!(item, SelectProjectionItem::Expr { expr, .. } if expr_has_window(expr)),
        )
}
