//! What happens to joined rows: group them, compute the result from them one at a time, or keep
//! them for the general SELECT path.

use super::*;
use crate::exec::scan::projection::{Added, Projected, ProjectedRows, Projection};
use crate::exec::scan::{GroupPlan, GroupedRows, Groups};

/// GROUP BY and aggregates, holding one row and the running aggregates of each group.
pub(in crate::exec) struct GroupSink<'p, 'e> {
    groups: Groups<'p, 'e>,
    env: scan::Env<'p>,
    counts_only: bool,
    supported: bool,
}

impl<'p, 'e> GroupSink<'p, 'e> {
    pub(in crate::exec) fn new(
        plan: &'p GroupPlan<'e>,
        stmt: &SelectStmt<'_>,
        expanded: &[ExpandedSelectItem<'_>],
        env: scan::Env<'p>,
    ) -> Self {
        let only_aggregates = expanded.iter().all(|item| {
            matches!(item.kind, ExpandedSelectKind::Expr(e) if matches!(
                e.kind,
                ExprKind::Aggregate { .. }
            ))
        });
        Self {
            groups: Groups::new(plan, env.ctx),
            env,
            counts_only: plan.only_counts_rows()
                && only_aggregates
                && stmt.having.is_none()
                && stmt.order_by.is_empty(),
            supported: true,
        }
    }

    /// The groups, or `None` if a row had a value that cannot be grouped here.
    pub(in crate::exec) fn finish(self) -> Result<Option<GroupedRows>, SqlError> {
        if !self.supported {
            return Ok(None);
        }
        self.groups.finish().map(Some)
    }
}

impl Sink for GroupSink<'_, '_> {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        self.supported = self.groups.add(&RowRef::values(row), &self.env)?;
        Ok(if self.supported {
            Flow::Continue
        } else {
            Flow::Stop
        })
    }

    fn counts_only(&self) -> bool {
        self.counts_only
    }

    fn add(&mut self, rows: usize) {
        self.groups.add_counted(rows as u64);
    }
}

/// The result of a query without groups.
pub(in crate::exec) struct ProjectSink<'p, 'e> {
    rows: ProjectedRows<'p, 'e>,
    env: scan::Env<'p>,
    supported: bool,
}

impl<'p, 'e> ProjectSink<'p, 'e> {
    pub(in crate::exec) fn new(plan: &'p Projection<'e>, env: scan::Env<'p>) -> Self {
        Self {
            rows: ProjectedRows::new(plan, env.ctx),
            env,
            supported: true,
        }
    }

    /// The result, or `None` if a row had a value that cannot be sorted here.
    pub(in crate::exec) fn finish(self) -> Result<Option<Projected>, SqlError> {
        if !self.supported {
            return Ok(None);
        }
        self.rows.finish(self.env.ctx).map(Some)
    }
}

impl Sink for ProjectSink<'_, '_> {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        let added = self.rows.add(&RowRef::values(row), &self.env)?;
        self.supported = added != Added::Unsupported;
        Ok(match added {
            Added::More => Flow::Continue,
            Added::Enough | Added::Unsupported => Flow::Stop,
        })
    }
}

/// Keeps the joined rows for the SELECT paths that need them all.
pub(in crate::exec) struct CollectSink {
    rows: Vec<Vec<Value>>,
    stop_at: Option<usize>,
    charge: Charge,
}

impl CollectSink {
    pub(in crate::exec) fn new(stop_at: Option<usize>, ctx: EvalCtx<'_>) -> Self {
        Self {
            rows: Vec::new(),
            stop_at,
            charge: memory_charge(ctx),
        }
    }

    /// The rows, and the charge for them, which is to be kept as long as they are.
    pub(in crate::exec) fn finish(self) -> (Vec<Vec<Value>>, Charge) {
        (self.rows, self.charge)
    }
}

impl Sink for CollectSink {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        self.charge.add(estimate_row_bytes(row))?;
        self.rows.push(row.to_vec());
        Ok(if self.stop_at.is_some_and(|n| self.rows.len() >= n) {
            Flow::Stop
        } else {
            Flow::Continue
        })
    }
}
