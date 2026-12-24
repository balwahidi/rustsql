//! Window functions of a query without groups, over rows that come one at a time. What is kept of
//! a row are the columns that the select list needs, the arguments of the functions, and a binary
//! key for each order that a function works in. Partitions and rows with the same place in the
//! order are found by comparing those keys.
//!
//! Frames start with the partition and end with the current row, its peers or the partition. All
//! others are left to `evaluate_windows`.

use std::ops::Range;

use super::batches::{NO_SPAN, TableRows};
use super::projection::Output;
use super::*;
use crate::ast::WindowSpec;
use crate::exec::sort::{KeySorter, SortTerm};

/// The last row that a function takes into account.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameEnd {
    Row,
    /// The last one with the same place in the order.
    Peers,
    Partition,
}

/// A window function. Its arguments are positions in [`WindowPlan::args`].
enum Function {
    RowNumber,
    Rank,
    DenseRank,
    PercentRank,
    CumeDist,
    Ntile(Option<usize>),
    CountAll,
    Count(usize),
    Sum(usize),
    Avg(usize),
    Extreme {
        arg: usize,
        wanted: Ordering,
        collation: Collation,
    },
    First(usize),
    Last(usize),
    /// `LAG` and `LEAD`: the value of the row that is so many rows away, or else the default.
    Neighbour {
        arg: usize,
        distance: usize,
        is_before: bool,
        default: Option<usize>,
    },
}

struct Window<'e> {
    expr: &'e Expr<'e>,
    function: Function,
    frame: FrameEnd,
    /// Position in [`WindowPlan::orders`].
    order: usize,
}

/// `PARTITION BY` and `ORDER BY` of a window.
struct WindowOrder<'e> {
    keys: Vec<(Node<'e>, Span)>,
    terms: Vec<SortTerm>,
    /// How many of the keys are those of `PARTITION BY`.
    partition_keys: usize,
    spec: &'e WindowSpec<'e>,
}

impl WindowOrder<'_> {
    fn is(&self, spec: &WindowSpec<'_>) -> bool {
        let (a, b) = (self.spec, spec);
        a.partition_by.len() == b.partition_by.len()
            && a.order_by.len() == b.order_by.len()
            && a.partition_by
                .iter()
                .zip(&b.partition_by)
                .all(|(a, b)| rollup::same_expr(a, b))
            && a.order_by
                .iter()
                .zip(&b.order_by)
                .all(|(a, b)| a.direction == b.direction && rollup::same_expr(&a.expr, &b.expr))
    }
}

/// The window functions of a query, compiled.
pub(super) struct WindowPlan<'e> {
    windows: Vec<Window<'e>>,
    orders: Vec<WindowOrder<'e>>,
    args: Vec<(Node<'e>, Span)>,
    /// Columns of a row without the arguments and results, which come after them.
    width: usize,
    /// Columns that the select list and `ORDER BY` need.
    columns: Vec<usize>,
    /// The order in which rows leave, if that is not the one in which they came.
    final_order: Option<usize>,
}

impl<'e> WindowPlan<'e> {
    /// `None` if a function has to be left to the general path.
    pub(super) fn new(compiler: &Compiler<'e>, output: &Output<'e>) -> Option<Self> {
        let mut calls = Vec::new();
        let mut seen = HashSet::new();
        for item in output.items {
            if let ExpandedSelectKind::Expr(e) = item.kind {
                collect_window_exprs(e, false, &mut seen, &mut calls);
            }
        }
        for by in &output.stmt.order_by {
            collect_window_exprs(&by.expr, true, &mut seen, &mut calls);
        }
        let mut plan = Self {
            windows: Vec::with_capacity(calls.len()),
            orders: Vec::new(),
            args: Vec::new(),
            width: compiler.env.scope.total_cols,
            columns: Vec::new(),
            final_order: None,
        };
        for (expr, _) in calls {
            let window = plan.window(compiler, expr)?;
            if !plan.orders[window.order].terms.is_empty() {
                plan.final_order = Some(window.order);
            }
            plan.windows.push(window);
        }
        if !output.stmt.order_by.is_empty() {
            plan.final_order = None;
        }
        Some(plan)
    }

    fn window(&mut self, compiler: &Compiler<'e>, expr: &'e Expr<'e>) -> Option<Window<'e>> {
        let ExprKind::Window { func, args, over } = &expr.kind else {
            return None;
        };
        let frame = match &over.frame {
            None => FrameEnd::Peers,
            Some(frame) => match (&frame.start, &frame.end) {
                (WindowFrameBound::UnboundedPreceding, WindowFrameBound::UnboundedFollowing) => {
                    FrameEnd::Partition
                }
                (WindowFrameBound::UnboundedPreceding, WindowFrameBound::CurrentRow) => {
                    match frame.unit {
                        WindowFrameUnit::Rows => FrameEnd::Row,
                        WindowFrameUnit::Range => FrameEnd::Peers,
                    }
                }
                _ => return None,
            },
        };
        let Env {
            scope, ctx, params, ..
        } = compiler.env;
        let collation = |e: &Expr<'_>| {
            let derived = infer_expr_collation(e, Some(scope), None, ctx).ok()?;
            Some(derived.collation)
        };
        let mut arg = |e: &'e Expr<'e>| {
            self.args.push((compiler.node(e)?, e.span));
            Some(self.args.len() - 1)
        };
        let function = match (func, args.as_slice()) {
            (WindowFunc::RowNumber, _) => Function::RowNumber,
            (WindowFunc::Rank, _) => Function::Rank,
            (WindowFunc::DenseRank, _) => Function::DenseRank,
            (WindowFunc::PercentRank, _) => Function::PercentRank,
            (WindowFunc::CumeDist, _) => Function::CumeDist,
            (WindowFunc::Ntile, [groups]) => {
                Function::Ntile(positive_argument("ntile", groups, ctx, params).ok()?)
            }
            (WindowFunc::CountStar, _) => Function::CountAll,
            (WindowFunc::Count, [e]) => Function::Count(arg(e)?),
            (WindowFunc::Sum | WindowFunc::Avg, [e]) => {
                let index = arg(e)?;
                let node = std::mem::replace(&mut self.args[index].0, Node::Const(EvalValue::Null));
                self.args[index].0 = compiler.numeric_node(e, node);
                match func {
                    WindowFunc::Sum => Function::Sum(index),
                    _ => Function::Avg(index),
                }
            }
            (WindowFunc::Min | WindowFunc::Max, [e]) => Function::Extreme {
                arg: arg(e)?,
                wanted: match func {
                    WindowFunc::Min => Ordering::Less,
                    _ => Ordering::Greater,
                },
                collation: collation(e)?,
            },
            (WindowFunc::FirstValue, [e]) => Function::First(arg(e)?),
            (WindowFunc::LastValue, [e]) => Function::Last(arg(e)?),
            (WindowFunc::Lag | WindowFunc::Lead, [e, rest @ ..]) => {
                let distance = match rest.first().map(|e| compiler.node(e)) {
                    None => 1,
                    Some(Some(Node::Const(n))) => usize::try_from(int_constant(&n)?).ok()?,
                    Some(_) => return None,
                };
                let arg_number = arg(e)?;
                let default = match rest.get(1) {
                    None => None,
                    Some(e) => {
                        let number = arg(e)?;
                        // Values of two types would have to be converted to the one that both
                        // have in common. A constant or column has no effect if it is not needed.
                        let column_type = compiler.column_type(&self.args[arg_number].0);
                        let same_type = match &self.args[number].0 {
                            Node::Const(EvalValue::Null) => true,
                            node @ Node::Column(_) => {
                                column_type.is_some() && column_type == compiler.column_type(node)
                            }
                            _ => false,
                        };
                        // With a default, their common type is a string.
                        let same_type = same_type
                            && !matches!(column_type, Some(ColumnType::Enum | ColumnType::Set));
                        if !same_type {
                            return None;
                        }
                        Some(number)
                    }
                };
                Function::Neighbour {
                    arg: arg_number,
                    distance,
                    is_before: *func == WindowFunc::Lag,
                    default,
                }
            }
            _ => return None,
        };
        let order = match self.orders.iter().position(|order| order.is(over)) {
            Some(order) => order,
            None => {
                let mut keys = Vec::new();
                let mut terms = Vec::new();
                let partition = over.partition_by.iter().map(|e| (e, SortDirection::Asc));
                let order_by = over.order_by.iter().map(|by| (&by.expr, by.direction));
                for (e, direction) in partition.chain(order_by) {
                    keys.push((compiler.node(e)?, e.span));
                    terms.push((direction, collation(e)?));
                }
                self.orders.push(WindowOrder {
                    keys,
                    terms,
                    partition_keys: over.partition_by.len(),
                    spec: over,
                });
                self.orders.len() - 1
            }
        };
        Some(Window {
            expr,
            function,
            frame,
            order,
        })
    }

    /// Where a row has the result of each function, by the address of its expression.
    pub(super) fn results(&self) -> HashMap<usize, usize> {
        let windows = self.windows.iter().zip(self.first_result()..);
        windows
            .map(|(window, column)| (expr_ptr_key(window.expr), column))
            .collect()
    }

    /// Where a row begins to have results.
    pub(super) fn first_result(&self) -> usize {
        self.width + self.args.len()
    }

    /// Sets what is to be kept of a row.
    pub(super) fn keep_columns(&mut self, columns: Vec<usize>) {
        self.columns = columns;
    }
}

/// The rows of a query with window functions.
pub(super) struct WindowRows<'p, 'e> {
    plan: &'p WindowPlan<'e>,
    ctx: EvalCtx<'p>,
    rows: TableRows,
    /// The arguments for the row at hand.
    args: Vec<Value>,
    sorters: Vec<KeySorter<'p>>,
    /// For each order, how many bytes of the key of a row are the key of its partition.
    partition_keys: Vec<Vec<u32>>,
    memory: Charge,
}

impl<'p, 'e> WindowRows<'p, 'e> {
    pub(super) fn new(plan: &'p WindowPlan<'e>, ctx: EvalCtx<'p>) -> Self {
        let args = plan.width..plan.width + plan.args.len();
        Self {
            plan,
            ctx,
            rows: TableRows::new(plan.columns.iter().copied().chain(args)),
            args: vec![Value::Null; plan.args.len()],
            sorters: plan
                .orders
                .iter()
                .map(|order| KeySorter::new(&order.terms, None, ctx))
                .collect(),
            partition_keys: vec![Vec::new(); plan.orders.len()],
            memory: memory_charge(ctx),
        }
    }

    /// Adds a row. Returns `false` if it has a value that cannot be a key here.
    pub(super) fn add(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<bool, SqlError> {
        let Ok(number) = u32::try_from(self.rows.len()) else {
            return Ok(false);
        };
        let orders = self.plan.orders.iter().zip(&mut self.sorters);
        for ((order, sorter), partition_keys) in orders.zip(&mut self.partition_keys) {
            if order.terms.is_empty() {
                continue;
            }
            sorter.start();
            let mut partition_key = 0;
            for (term, (node, span)) in order.keys.iter().enumerate() {
                if !sorter.append(term, node.eval(row, env)?.into_result(*span)?) {
                    return Ok(false);
                }
                if term + 1 == order.partition_keys {
                    partition_key = sorter.key_len() as u32;
                }
            }
            sorter.push(number)?;
            partition_keys.push(partition_key);
        }
        for (value, (node, span)) in self.args.iter_mut().zip(&self.plan.args) {
            *value = materialized_value(match node {
                Node::Column(column) => row.column_value(*column, NO_SPAN)?,
                _ => match node.eval(row, env)? {
                    // Kept as another type, which counts differently.
                    EvalValue::RawStringBytes(_) => return Ok(false),
                    value => value.to_sql_value(*span)?,
                },
            });
        }
        self.rows.push_with(row, &mut self.args)?;
        let keys = self.partition_keys.len() * self.rows.len() * size_of::<u32>();
        self.memory.grow_to(self.rows.bytes() + keys)?;
        Ok(true)
    }

    /// Computes the functions and passes every row to `emit` with their results, until that
    /// returns `false`. Rows are left out if `is_wanted` returns `false`; it is given a row that
    /// has nothing but the results.
    pub(super) fn finish(
        self,
        mut is_wanted: impl FnMut(&[Value]) -> Result<bool, SqlError>,
        mut emit: impl FnMut(&RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<(), SqlError> {
        let Self {
            plan,
            ctx,
            mut rows,
            sorters,
            partition_keys,
            mut memory,
            ..
        } = self;
        let mut results: Vec<Results> = Vec::new();
        results.resize_with(plan.windows.len(), || Results::Numbers(Vec::new()));
        let mut final_order = None;
        for (i, (sorter, partition_keys)) in sorters.into_iter().zip(partition_keys).enumerate() {
            let sorted = if plan.orders[i].terms.is_empty() {
                SortedRows::unsorted(rows.len())
            } else {
                SortedRows::new(sorter, &partition_keys)?
            };
            memory.add(rows.len() * (size_of::<u32>() + size_of::<Step>()))?;
            for (window, result) in plan.windows.iter().zip(&mut results) {
                if window.order == i {
                    let mut out = window.function.results(rows.len());
                    memory.add(out.bytes())?;
                    window.compute(&rows, plan.columns.len(), &sorted, &mut out, ctx)?;
                    *result = out;
                }
            }
            if plan.final_order == Some(i) {
                final_order = Some(sorted.order);
            }
        }
        let first_result = plan.first_result();
        let mut row = vec![Value::Null; first_result + plan.windows.len()];
        for i in 0..rows.len() {
            if (i as u64).is_multiple_of(CANCEL_CHECK_ROWS) {
                ctx.check_cancelled()?;
            }
            let number = final_order.as_ref().map_or(i, |order| order[i] as usize);
            for (value, result) in row[first_result..].iter_mut().zip(&mut results) {
                *value = window_value(result.take(number));
            }
            if !is_wanted(&row)? {
                continue;
            }
            rows.take(number, &mut row);
            if !emit(&RowRef::values(&row))? {
                break;
            }
        }
        Ok(())
    }
}

/// How a row in an order differs from the one before it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Peer,
    Next,
    NewPartition,
}

/// Rows in one of the orders.
struct SortedRows {
    /// The number of each row.
    order: Vec<u32>,
    steps: Vec<Step>,
}

impl SortedRows {
    /// All rows as they came, in one partition.
    fn unsorted(count: usize) -> Self {
        let mut steps = vec![Step::Peer; count];
        if let Some(first) = steps.first_mut() {
            *first = Step::NewPartition;
        }
        Self {
            order: (0..count as u32).collect(),
            steps,
        }
    }

    /// `partition_keys` has, for each row, the length of the part of its key that is the key of
    /// the partition.
    fn new(sorter: KeySorter<'_>, partition_keys: &[u32]) -> Result<Self, SqlError> {
        let mut sorted = Self {
            order: Vec::with_capacity(partition_keys.len()),
            steps: Vec::with_capacity(partition_keys.len()),
        };
        let mut before: Vec<u8> = Vec::new();
        sorter.visit(|key, row| {
            // No key is the beginning of another, so the length of one partition key will do.
            let partition = partition_keys[row as usize] as usize;
            let step =
                if sorted.order.is_empty() || before.get(..partition) != Some(&key[..partition]) {
                    Step::NewPartition
                } else if before[partition..] == key[partition..] {
                    Step::Peer
                } else {
                    Step::Next
                };
            if step != Step::Peer {
                before.clear();
                before.extend_from_slice(key);
            }
            sorted.order.push(row);
            sorted.steps.push(step);
            Ok(true)
        })?;
        Ok(sorted)
    }

    /// Splits the positions in `range` before each step of which `ends` says so.
    fn split(
        &self,
        range: Range<usize>,
        ends: impl Fn(Step) -> bool,
    ) -> impl Iterator<Item = Range<usize>> {
        let mut start = range.start;
        std::iter::from_fn(move || {
            if start == range.end {
                return None;
            }
            let rest = &self.steps[start + 1..range.end];
            let len = rest.iter().position(|&step| ends(step));
            let end = len.map_or(range.end, |len| start + 1 + len);
            Some(std::mem::replace(&mut start, end)..end)
        })
    }

    fn partitions(&self) -> impl Iterator<Item = Range<usize>> {
        self.split(0..self.order.len(), |step| step == Step::NewPartition)
    }

    /// The parts of a partition whose rows have the same frame. Each frame has the rows of all
    /// parts so far.
    fn frames(&self, partition: Range<usize>, end: FrameEnd) -> impl Iterator<Item = Range<usize>> {
        self.split(partition, move |step| match end {
            FrameEnd::Row => true,
            FrameEnd::Peers => step != Step::Peer,
            FrameEnd::Partition => false,
        })
    }
}

/// The results of a function by row number.
enum Results {
    Numbers(Vec<i64>),
    Values(Vec<Value>),
}

impl Results {
    fn bytes(&self) -> usize {
        match self {
            Self::Numbers(numbers) => size_of_val(numbers.as_slice()),
            Self::Values(values) => size_of_val(values.as_slice()),
        }
    }

    fn take(&mut self, row: usize) -> Value {
        match self {
            Self::Numbers(numbers) => Value::BigInt(numbers[row]),
            Self::Values(values) => std::mem::replace(&mut values[row], Value::Null),
        }
    }

    fn number(&mut self, row: u32, number: usize) {
        if let Self::Numbers(numbers) = self {
            numbers[row as usize] = number as i64;
        }
    }

    fn value(&mut self, row: u32, value: Value) {
        if let Self::Values(values) = self {
            values[row as usize] = value;
        }
    }
}

impl Function {
    /// Room for the results.
    fn results(&self, rows: usize) -> Results {
        match self {
            Self::RowNumber | Self::Rank | Self::DenseRank | Self::CountAll | Self::Count(_) => {
                Results::Numbers(vec![0; rows])
            }
            _ => Results::Values(vec![Value::Null; rows]),
        }
    }
}

impl Window<'_> {
    /// `rows` have the arguments after `first_arg` other columns.
    fn compute(
        &self,
        rows: &TableRows,
        first_arg: usize,
        sorted: &SortedRows,
        out: &mut Results,
        ctx: EvalCtx<'_>,
    ) -> Result<(), SqlError> {
        let order = &sorted.order;
        let value = |arg: usize, at: usize| &rows.row(order[at] as usize)[first_arg + arg];
        let check = |at: usize| match (at as u64).is_multiple_of(CANCEL_CHECK_ROWS) {
            true => ctx.check_cancelled(),
            false => Ok(()),
        };
        for partition in sorted.partitions() {
            ctx.check_cancelled()?;
            let (start, len) = (partition.start, partition.len());
            let peers = || sorted.frames(partition.clone(), FrameEnd::Peers);
            let frames = || sorted.frames(partition.clone(), self.frame);
            match self.function {
                Function::RowNumber => {
                    for (&row, number) in order[partition].iter().zip(1..) {
                        out.number(row, number);
                    }
                }
                Function::Rank => {
                    for peers in peers() {
                        let rank = peers.start - start + 1;
                        order[peers].iter().for_each(|&row| out.number(row, rank));
                    }
                }
                Function::DenseRank => {
                    for (peers, rank) in peers().zip(1..) {
                        order[peers].iter().for_each(|&row| out.number(row, rank));
                    }
                }
                Function::PercentRank => {
                    for peers in peers() {
                        let share = match len {
                            1 => 0.0,
                            _ => (peers.start - start) as f64 / (len - 1) as f64,
                        };
                        for &row in &order[peers] {
                            out.value(row, Value::Float(share));
                        }
                    }
                }
                Function::CumeDist => {
                    for peers in peers() {
                        let share = (peers.end - start) as f64 / len as f64;
                        for &row in &order[peers] {
                            out.value(row, Value::Float(share));
                        }
                    }
                }
                Function::Ntile(None) => {}
                Function::Ntile(Some(groups)) => {
                    // The first `len % groups` groups have one row more than the others.
                    let (size, longer) = (len / groups, len % groups);
                    for (i, &row) in order[partition].iter().enumerate() {
                        let group = if i < longer * (size + 1) {
                            i / (size + 1)
                        } else {
                            longer + (i - longer * (size + 1)) / size.max(1)
                        };
                        out.value(row, Value::UInt(group as u64 + 1));
                    }
                }
                Function::CountAll => {
                    for frame in frames() {
                        let count = frame.end - start;
                        order[frame].iter().for_each(|&row| out.number(row, count));
                    }
                }
                Function::Count(arg) => {
                    let mut count = 0;
                    for frame in frames() {
                        for at in frame.clone() {
                            check(at)?;
                            count += usize::from(!matches!(value(arg, at), Value::Null));
                        }
                        order[frame].iter().for_each(|&row| out.number(row, count));
                    }
                }
                Function::Sum(arg) | Function::Avg(arg) => {
                    let is_sum = matches!(self.function, Function::Sum(_));
                    let name = if is_sum { "SUM" } else { "AVG" };
                    let span = self.expr.span;
                    let mut total = SumAcc::Empty;
                    let mut count = 0;
                    for frame in frames() {
                        for at in frame.clone() {
                            check(at)?;
                            let input = value_to_eval(value(arg, at));
                            count += u64::from(total.add_eval(&input, name, ctx, span)?);
                        }
                        let result = if is_sum {
                            total.finalize_sum_eval()
                        } else {
                            total.finalize_avg_eval(count, span)?
                        };
                        let result = result.to_sql_value(span)?;
                        for &row in &order[frame] {
                            out.value(row, result.clone());
                        }
                    }
                }
                Function::Extreme {
                    arg,
                    wanted,
                    collation,
                } => {
                    let mut best = &Value::Null;
                    for frame in frames() {
                        for at in frame.clone() {
                            check(at)?;
                            let value = value(arg, at);
                            if !matches!(value, Value::Null)
                                && (matches!(best, Value::Null)
                                    || minmax_cmp(value, best, collation) == wanted)
                            {
                                best = value;
                            }
                        }
                        for &row in &order[frame] {
                            out.value(row, best.clone());
                        }
                    }
                }
                Function::First(arg) => {
                    for &row in &order[partition] {
                        out.value(row, value(arg, start).clone());
                    }
                }
                Function::Last(arg) => {
                    for frame in frames() {
                        let last = value(arg, frame.end - 1);
                        for &row in &order[frame] {
                            out.value(row, last.clone());
                        }
                    }
                }
                Function::Neighbour {
                    arg,
                    distance,
                    is_before,
                    default,
                } => {
                    for at in partition.clone() {
                        check(at)?;
                        let other = if is_before {
                            at.checked_sub(distance).filter(|&at| at >= start)
                        } else {
                            at.checked_add(distance).filter(|&at| at < partition.end)
                        };
                        let found = match (other, default) {
                            (Some(other), _) => value(arg, other),
                            (None, Some(default)) => value(default, at),
                            (None, None) => continue,
                        };
                        out.value(order[at], found.clone());
                    }
                }
            }
        }
        Ok(())
    }
}
