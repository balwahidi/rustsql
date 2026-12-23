//! Visiting the operands of an expression, to rewrite a tree in place.

use super::{Expr, ExprKind, WindowFrameBound, WindowFrameOffset};

impl<'a> Expr<'a> {
    /// Calls `f` for every direct operand, not entering subqueries.
    pub(crate) fn for_each_child_mut(&mut self, f: &mut dyn FnMut(&mut Expr<'a>)) {
        match &mut self.kind {
            ExprKind::NullLit
            | ExprKind::BoolLit(_)
            | ExprKind::IntLit(_)
            | ExprKind::DecLit(_)
            | ExprKind::StrLit(_)
            | ExprKind::HexLit(_)
            | ExprKind::BitLit(..)
            | ExprKind::Placeholder(_)
            | ExprKind::Column { .. }
            | ExprKind::SysVar { .. }
            | ExprKind::UserVar(_)
            | ExprKind::ScalarSubquery(_)
            | ExprKind::Exists { .. }
            | ExprKind::CurrentUser
            | ExprKind::ConnectionId
            | ExprKind::DefaultVal => {}
            ExprKind::UnaryPos(e)
            | ExprKind::UnaryNeg(e)
            | ExprKind::UnaryBinary(e)
            | ExprKind::Not(e)
            | ExprKind::IsNull { expr: e, .. }
            | ExprKind::AssignUserVar { value: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::Collate { expr: e, .. }
            | ExprKind::ConvertUsing { expr: e, .. }
            | ExprKind::InSubquery { expr: e, .. }
            | ExprKind::QuantifiedSubquery { expr: e, .. } => f(e),
            ExprKind::Binary { left, right, .. } => {
                f(left);
                f(right);
            }
            ExprKind::Between {
                expr, low, high, ..
            } => {
                f(expr);
                f(low);
                f(high);
            }
            ExprKind::InList { expr, list, .. } => {
                f(expr);
                list.iter_mut().for_each(f);
            }
            ExprKind::Like {
                expr,
                pattern,
                escape,
                ..
            } => {
                f(expr);
                f(pattern);
                if let Some(e) = escape {
                    f(e);
                }
            }
            ExprKind::Regexp { expr, pattern, .. } => {
                f(expr);
                f(pattern);
            }
            ExprKind::Case {
                operand,
                when_clauses,
                else_expr,
            } => {
                if let Some(e) = operand {
                    f(e);
                }
                for (when, then) in when_clauses {
                    f(when);
                    f(then);
                }
                if let Some(e) = else_expr {
                    f(e);
                }
            }
            ExprKind::FuncCall { args, .. } | ExprKind::Aggregate { args, .. } => {
                args.iter_mut().for_each(f);
            }
            ExprKind::Window { args, over, .. } => {
                args.iter_mut().for_each(&mut *f);
                over.partition_by.iter_mut().for_each(&mut *f);
                over.order_by.iter_mut().for_each(|o| f(&mut o.expr));
                for bound in over
                    .frame
                    .iter_mut()
                    .flat_map(|fr| [&mut fr.start, &mut fr.end])
                {
                    if let WindowFrameBound::Preceding(offset)
                    | WindowFrameBound::Following(offset) = bound
                    {
                        let (WindowFrameOffset::Expr(e)
                        | WindowFrameOffset::Interval { amount: e, .. }) = offset;
                        f(e);
                    }
                }
            }
            ExprKind::GroupConcat {
                exprs, order_by, ..
            } => {
                exprs.iter_mut().for_each(&mut *f);
                order_by.iter_mut().for_each(|o| f(&mut o.expr));
            }
            ExprKind::DateAddSub { base, amount, .. } => {
                f(base);
                f(amount);
            }
        }
    }
}
