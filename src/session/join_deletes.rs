//! A `DELETE` of several tables with foreign keys, where the order of the rows decides between an
//! error and success. MySQL deletes the rows of the first table of its join, and of the tables it
//! knows to have one row, while the join reads on. The rows of the other tables are kept until the
//! join is done and then deleted table by table, in the order of the `FROM` clause. So a later row of the join may be gone, or no
//! longer match, by the time the join comes to it.

use std::collections::BTreeMap;

use super::fk_walk::{FkWalk, Stop};
use super::*;
use crate::ast::BinaryOp;

/// The join of the statement, ready to be gone through once more.
pub(super) struct Reading<'x> {
    /// The storage key of each table of the join, `None` where its rows are not deleted here.
    slots: Vec<Option<String>>,
    columns: Vec<std::ops::Range<usize>>,
    targets: Vec<usize>,
    order: JoinOrder,
    rows: Vec<crate::exec::KeyedJoinRow>,
    holds: Box<Holds<'x>>,
}

/// Whether the join gives a row with these keys and values.
type Holds<'x> = dyn Fn(&[Option<Vec<u8>>], &[Value]) -> Result<bool, SqlError> + 'x;

impl<'x> Reading<'x> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        scope: QueryScope,
        mut rows: Vec<crate::exec::KeyedJoinRow>,
        target_slots: &[usize],
        table_rows: &[Option<Vec<KeyedRow>>],
        stmt: &'x MultiDeleteStmt<'x>,
        ctx: EvalCtx<'x>,
        params: &'x [Value],
    ) -> Result<Self, SqlError> {
        let order = join_order(&scope, stmt, table_rows, &rows, target_slots, ctx, params)?;
        // As the nested loop yields them, with each table in the order of its keys.
        rows.sort_by(|a, b| {
            (order.slots.iter())
                .map(|&slot| a.keys[slot].cmp(&b.keys[slot]))
                .find(|order| order.is_ne())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let slots = (scope.tables.iter())
            .map(|table| Some(table.table_name.clone()))
            .collect();
        let columns = (scope.tables.iter())
            .map(|table| table.col_offset..table.col_offset + table.schema.columns.len())
            .collect();
        let mut targets = target_slots.to_vec();
        targets.sort_unstable();
        targets.dedup();
        let holds = move |keys: &[Option<Vec<u8>>], row: &[Value]| {
            let condition = stmt.where_clause.as_ref();
            crate::exec::joined_row_holds(&scope, &stmt.joins, condition, keys, row, ctx, params)
        };
        Ok(Self {
            slots,
            columns,
            targets,
            order,
            rows,
            holds: Box::new(holds),
        })
    }

    /// Puts the rows that the statement deletes in the order in which MySQL deletes them, for one
    /// that deletes them one by one. `key` gives the storage key of the table of a row and the key
    /// of the row.
    pub(super) fn put_in_order<R>(&self, rows: &mut [R], key: impl Fn(&R) -> (&str, &[u8])) {
        let mut places: HashMap<(&str, &[u8]), usize> = HashMap::new();
        let keys_of = |slot: usize| {
            let table = self.slots[slot].as_deref().unwrap_or_default();
            (self.rows.iter())
                .filter_map(move |joined| Some((table, joined.keys[slot].as_deref()?)))
        };
        let (at_once, later): (Vec<usize>, Vec<usize>) =
            (self.targets.iter()).partition(|slot| self.order.immediate.contains(slot));
        for joined in &self.rows {
            for &slot in &at_once {
                let table = self.slots[slot].as_deref().unwrap_or_default();
                if let Some(key) = joined.keys[slot].as_deref() {
                    let next = places.len();
                    places.entry((table, key)).or_insert(next);
                }
            }
        }
        for slot in later {
            for place in keys_of(slot).collect::<BTreeSet<_>>() {
                let next = places.len();
                places.entry(place).or_insert(next);
            }
        }
        rows.sort_by_cached_key(|row| places.get(&key(row)).copied());
    }

    /// Deletes the rows of the join as MySQL does, and returns how many the statement deleted
    /// itself.
    pub(super) fn walk(
        &self,
        walk: &mut FkWalk<'_, '_>,
        seeds: &[(String, Vec<KeyedRow>)],
    ) -> Result<u64, Stop> {
        // A temporary table is not among the seeds any more.
        let tables: Vec<Option<usize>> = (self.slots.iter())
            .map(|key| {
                let key = key.as_ref()?;
                seeds.iter().any(|seed| &seed.0 == key).then_some(())?;
                walk.position(key)
            })
            .collect();
        // Other tables of the join can be changed by the keys as well.
        let joined_tables: Vec<Option<usize>> = (self.slots.iter())
            .map(|key| walk.position(key.as_ref()?))
            .collect();
        // The rows that were deleted while the join read.
        let mut at_once: BTreeSet<(usize, &[u8])> = BTreeSet::new();
        let mut deleted = 0;
        let mut kept: Vec<BTreeMap<&[u8], &[Value]>> = vec![BTreeMap::new(); tables.len()];
        // The keys of the rows that are in the buffers of the join, table by table in its order.
        let mut read: Vec<Option<&[u8]>> = Vec::new();
        'rows: for joined in &self.rows {
            let same = (self.order.slots.iter().zip(&read))
                .take_while(|&(&slot, &key)| joined.keys[slot].as_deref() == key)
                .count();
            read.truncate(same);
            let mut keys = Cow::Borrowed(&joined.keys);
            let mut row = Cow::Borrowed(&joined.row);
            let mut changed = false;
            for &slot in &self.order.slots[same..] {
                if let (Some(table), Some(key)) = (joined_tables[slot], &joined.keys[slot])
                    && let Some(change) = walk.change(table, key)
                {
                    changed = true;
                    let columns = self.columns[slot].clone();
                    match &change.new {
                        Some(new) => row.to_mut()[columns].clone_from_slice(new),
                        // The left join finds no row in its place.
                        None if self.order.left_inner.contains(&slot) => {
                            keys.to_mut()[slot] = None;
                            row.to_mut()[columns].fill(Value::Null);
                        }
                        None => continue 'rows,
                    }
                }
                read.push(joined.keys[slot].as_deref());
            }
            if changed && !(self.holds)(&keys, &row)? {
                read.truncate(same);
                continue;
            }
            for &slot in &self.targets {
                // A left joined table may have no row, or none any more.
                let (Some(table), Some(key), true) =
                    (tables[slot], &joined.keys[slot], keys[slot].is_some())
                else {
                    continue;
                };
                let old = &joined.row[self.columns[slot].clone()];
                if !self.order.immediate.contains(&slot) {
                    kept[slot].entry(key).or_insert(old);
                } else if at_once.insert((table, key.as_slice())) {
                    // MySQL counts the row even if the delete of another one of this row of the
                    // join has just taken it with it.
                    walk.delete(table, key, old)?;
                    deleted += 1;
                }
            }
        }
        // Table by table in the order of the `FROM` clause.
        for &slot in &self.targets {
            let Some(table) = tables[slot] else {
                continue;
            };
            for (key, old) in &kept[slot] {
                deleted += u64::from(walk.delete(table, key, old)?);
            }
        }
        Ok(deleted)
    }
}

struct JoinOrder {
    /// The tables as MySQL reads them.
    slots: Vec<usize>,
    /// The tables whose rows are deleted while the join reads.
    immediate: Vec<usize>,
    /// The tables that a `LEFT` or `RIGHT JOIN` gives rows of `NULL`.
    left_inner: Vec<usize>,
}

/// A column of a table of the join, both as positions.
type Column = (usize, usize);

/// What a condition says about a column.
enum Test<'e> {
    /// Equals a value that is known before any row is read.
    Value(&'e Expr<'e>),
    /// Is in a range or a list of such values.
    Range(&'e Expr<'e>),
    /// Is not `NULL`.
    NotNull(&'e Expr<'e>),
}

struct Terms<'e> {
    scope: &'e QueryScope,
    /// Tests of columns, each with the table it restricts if it is from the `ON` of an outer join.
    tests: Vec<(Column, Test<'e>, Option<usize>)>,
    equal: Vec<(Column, Column, Option<usize>)>,
    /// Columns that the condition cannot be true for where they are `NULL`.
    rejects_null: Vec<usize>,
}

impl<'e> Terms<'e> {
    fn column(&self, expr: &Expr<'_>) -> Option<Column> {
        let ExprKind::Column {
            schema,
            table,
            column,
        } = &expr.kind
        else {
            return None;
        };
        let found =
            (self.scope).resolve_column(schema.as_deref(), table.as_ref(), column, "where clause");
        found.ok().map(|(table, column, _)| (table, column))
    }

    fn add(&mut self, expr: &'e Expr<'e>, only: Option<usize>) {
        let ExprKind::Binary { op, left, right } = &expr.kind else {
            match &expr.kind {
                ExprKind::Between {
                    expr: tested,
                    low,
                    high,
                    negated: false,
                } if is_value(low) && is_value(high) => {
                    if let Some(column) = self.column(tested) {
                        self.compared(column, only);
                        self.tests.push((column, Test::Range(expr), only));
                    }
                }
                ExprKind::IsNull {
                    expr: tested,
                    negated: true,
                } => {
                    if let Some(column) = self.column(tested) {
                        self.compared(column, only);
                        self.tests.push((column, Test::NotNull(expr), only));
                    }
                }
                ExprKind::InList {
                    expr: tested,
                    list,
                    negated: false,
                } if list.iter().all(is_value) => {
                    if let Some(column) = self.column(tested) {
                        self.compared(column, only);
                        self.tests.push((column, Test::Range(expr), only));
                    }
                }
                _ => {}
            }
            return;
        };
        if matches!(op, BinaryOp::And) {
            self.add(left, only);
            self.add(right, only);
            return;
        }
        let ranged = matches!(
            op,
            BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq
        );
        if !ranged && !matches!(op, BinaryOp::Eq) {
            return;
        }
        let columns = [self.column(left), self.column(right)];
        self.reject_nulls(left, only);
        self.reject_nulls(right, only);
        match columns {
            [Some(a), Some(b)] if !ranged => self.equal.push((a, b, only)),
            [Some(column), None] if is_value(right) => {
                let test = if ranged {
                    Test::Range(expr)
                } else {
                    Test::Value(expr)
                };
                self.tests.push((column, test, only));
            }
            [None, Some(column)] if is_value(left) => {
                let test = if ranged {
                    Test::Range(expr)
                } else {
                    Test::Value(expr)
                };
                self.tests.push((column, test, only));
            }
            _ => {}
        }
    }

    fn note_columns<'x>(&self, expr: &mut Expr<'x>, read: &mut [BTreeSet<usize>]) {
        if let Some((table, column)) = self.column(expr) {
            read[table].insert(column);
        }
        let _ = expr.for_each_child_mut(&mut |child| {
            self.note_columns(child, read);
            Ok::<(), ()>(())
        });
    }

    fn compared(&mut self, column: Column, only: Option<usize>) {
        if only.is_none() {
            self.rejects_null.push(column.0);
        }
    }

    /// Notes the columns that make `expr` `NULL` when they are.
    fn reject_nulls(&mut self, expr: &Expr<'_>, only: Option<usize>) {
        match &expr.kind {
            ExprKind::Binary { op, left, right }
                if !matches!(op, BinaryOp::And | BinaryOp::Or | BinaryOp::NullSafeEq) =>
            {
                self.reject_nulls(left, only);
                self.reject_nulls(right, only);
            }
            ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => self.reject_nulls(inner, only),
            _ => {
                if let Some(column) = self.column(expr) {
                    self.compared(column, only);
                }
            }
        }
    }
}

/// Whether `expr` has its value before the first row.
fn is_value(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::BitLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::UserVar(_) => true,
        ExprKind::UnaryNeg(inner) | ExprKind::UnaryPos(inner) => is_value(inner),
        _ => false,
    }
}

/// How a table is read once the tables before it are.
#[derive(Clone, Copy)]
struct Access {
    cost: f64,
    /// The rows it gives for each row before it.
    rows: f64,
    /// The rows MySQL sorts the tables by: those of a range of an index, or all of them.
    found: f64,
}

struct Planner<'e> {
    terms: Terms<'e>,
    rows: Vec<Vec<&'e [Value]>>,
    ctx: EvalCtx<'e>,
    params: &'e [Value],
    total_cols: usize,
    constant: Vec<bool>,
    /// The columns of each table that the statement reads.
    read: Vec<BTreeSet<usize>>,
}

impl Planner<'_> {
    fn schema(&self, table: usize) -> &TableSchema {
        &self.terms.scope.tables[table].schema
    }

    /// The columns that `column` equals, itself first, for the table `of`.
    fn equals(&self, column: Column, of: usize) -> Vec<Column> {
        let mut class = vec![column];
        let mut next = 0;
        while next < class.len() {
            for &(a, b, only) in &self.terms.equal {
                if only.is_some_and(|only| only != of) {
                    continue;
                }
                for (from, to) in [(a, b), (b, a)] {
                    if from == class[next] && !class.contains(&to) {
                        class.push(to);
                    }
                }
            }
            next += 1;
        }
        class
    }

    /// The tests of values that hold for the column, also through columns equal to it.
    fn tests_of(&self, column: Column) -> Vec<(Column, &Test<'_>)> {
        let class = self.equals(column, column.0);
        (self.terms.tests.iter())
            .filter(|(tested, _, only)| {
                class.contains(tested) && only.is_none_or(|only| only == column.0)
            })
            .map(|(tested, test, _)| (*tested, test))
            .collect()
    }

    /// Whether the value of the column is known once the tables of `before` are read.
    fn is_known(&self, column: Column, before: &[usize]) -> bool {
        let class = self.equals(column, column.0);
        class.iter().skip(1).any(|other| before.contains(&other.0))
            || (self.tests_of(column).iter()).any(|(_, test)| matches!(test, Test::Value(_)))
    }

    /// How many rows of the table pass the tests of values of the column.
    fn matching(&self, column: Column) -> Result<f64, SqlError> {
        let tests = self.tests_of(column);
        let mut row = vec![Value::Null; self.total_cols];
        let mut count = 0;
        for stored in &self.rows[column.0] {
            let mut passes = true;
            for &(tested, test) in &tests {
                let (Test::Value(condition) | Test::Range(condition) | Test::NotNull(condition)) =
                    test;
                let at = self.terms.scope.tables[tested.0].col_offset + tested.1;
                row[at] = stored[column.1].clone();
                passes &= crate::exec::condition_holds(
                    self.terms.scope,
                    condition,
                    &row,
                    self.ctx,
                    self.params,
                )?;
                row[at] = Value::Null;
            }
            count += u32::from(passes);
        }
        Ok(f64::from(count))
    }

    /// How many values the tests allow the column, if they name them.
    fn listed(&self, column: Column) -> Option<f64> {
        (self.tests_of(column).iter())
            .filter_map(|(_, test)| match test {
                Test::Value(_) => Some(1.0),
                Test::Range(expr) => match &expr.kind {
                    ExprKind::InList { list, .. } => Some(list.len() as f64),
                    _ => None,
                },
                Test::NotNull(_) => None,
            })
            .min_by(f64::total_cmp)
    }

    /// The number of different values of the columns, `NULL` counting as one.
    fn distinct(&self, table: usize, columns: &[usize]) -> f64 {
        let defs = &self.schema(table).columns;
        let keys: BTreeSet<_> = (self.rows[table].iter())
            .map(|row| extract_fk_tuple_key(row, columns, defs))
            .collect();
        keys.len().max(1) as f64
    }

    /// The indexes of the table, the primary key first, with whether it holds the rows.
    fn indexes(&self, table: usize) -> Vec<(Vec<usize>, bool, bool)> {
        let schema = self.schema(table);
        let mut indexes = Vec::new();
        if !schema.pk_cols().is_empty() {
            indexes.push((schema.pk_cols().to_vec(), true, true));
        }
        for index in &schema.indexes {
            if !index.is_primary() && !index.is_fulltext() {
                indexes.push((index.columns.clone(), index.unique, false));
            }
        }
        indexes
    }

    fn access(&self, table: usize, before: &[usize], prefix: f64) -> Result<Access, SqlError> {
        // MySQL takes an empty table to have a row.
        let count = self.rows[table].len().max(1) as f64;
        // By a key that the tables before give a value.
        let mut by_key: Option<(f64, Vec<usize>)> = None;
        // Or a range of values of the first column of an index: its rows, cost and column.
        let mut range: Option<(f64, f64, usize)> = None;
        // The rows that pass the tests of an index, read by it or not, and the columns for which
        // MySQL knows that rather than guesses.
        let mut passing = count;
        let mut known_to_pass = Vec::new();
        let schema = self.schema(table);
        // Whether an index has all that the statement reads of the table.
        let covers = |columns: &[usize]| {
            (self.read[table].iter()).all(|c| columns.contains(c) || schema.pk_cols().contains(c))
        };
        let covered = self
            .indexes(table)
            .iter()
            .any(|(columns, ..)| covers(columns));
        for (columns, unique, clustered) in self.indexes(table) {
            let known = (columns.iter())
                .take_while(|&&column| self.is_known((table, column), before))
                .count();
            let linked = columns[..known].iter().any(|&column| {
                let class = self.equals((table, column), table);
                class.iter().skip(1).any(|other| before.contains(&other.0))
            });
            if linked {
                let fanout = if unique && known == columns.len() {
                    1.0
                } else {
                    count / self.distinct(table, &columns[..known])
                };
                if by_key.as_ref().is_none_or(|(rows, _)| fanout < *rows) {
                    by_key = Some((fanout, columns[..known].to_vec()));
                }
            } else if !self.tests_of((table, columns[0])).is_empty() {
                // MySQL takes each value of a unique index to find a row.
                let listed = (unique && columns.len() == 1)
                    .then(|| self.listed((table, columns[0])))
                    .flatten();
                let found = match listed {
                    Some(found) => found.min(count),
                    None => {
                        // MySQL counts at least a row for each value that is named.
                        let named = self.listed((table, columns[0])).unwrap_or(0.0);
                        self.matching((table, columns[0]))?.max(named)
                    }
                };
                passing = passing.min(found);
                known_to_pass.push(columns[0]);
                // MySQL reads the range if finding it costs less than reading all rows, from
                // an index that has all that is read where there is one.
                let finding = match clustered {
                    true => 0.51 + 0.1 * found,
                    false if covers(&columns) => 0.26 + 0.1 * found,
                    false => 0.26 + 0.35 * found,
                };
                let all_rows = if covered { 0.25 } else { 2.35 } + 0.1 * count;
                // Between tables MySQL takes one range of more than a few rows to cost the same
                // in such an index as in the rows themselves.
                let as_rows = !clustered
                    && covers(&columns)
                    && found >= 3.0
                    && self.listed((table, columns[0])).is_none();
                let cost = finding + 0.1 * found + if as_rows { 0.25 } else { 0.0 };
                if finding < all_rows && range.is_none_or(|(rows, ..)| found < rows) {
                    range = Some((found, cost, columns[0]));
                }
            }
        }
        let used = match (&by_key, range) {
            (Some((_, columns)), _) => columns.clone(),
            (None, Some((.., column))) => vec![column],
            (None, None) => Vec::new(),
        };
        // What is filtered out of the rows that are read, as MySQL guesses it.
        let mut filtered = 1.0;
        for column in 0..self.schema(table).columns.len() {
            if used.contains(&column) || known_to_pass.contains(&column) {
                continue;
            }
            let tests = self.tests_of((table, column));
            let class = self.equals((table, column), table);
            if tests.iter().any(|(_, test)| matches!(test, Test::Value(_)))
                || class.iter().skip(1).any(|other| before.contains(&other.0))
            {
                filtered *= 0.1;
            } else if tests.iter().any(|(_, test)| matches!(test, Test::Range(_))) {
                filtered *= 0.3333;
            }
        }
        let access = match (by_key, range) {
            (Some((fanout, _)), _) => Access {
                cost: prefix * (0.25 + 0.1 * fanout.max(1.0)),
                rows: fanout * filtered,
                found: fanout,
            },
            (None, Some((found, cost, _))) => Access {
                cost: prefix * cost,
                rows: found * filtered,
                found,
            },
            (None, None) => {
                // The tests of the indexed columns are known to pass `passing` rows.
                let out = passing.min(count * filtered);
                let cost = match before.is_empty() {
                    true => 0.25 + 0.1 * count,
                    // Through a join buffer.
                    false => 0.25 + 0.1 * (count - out) + 0.1 * prefix * out,
                };
                Access {
                    cost,
                    rows: out,
                    found: count,
                }
            }
        };
        Ok(access)
    }

    /// Marks the tables that have one row because a unique index is given a value.
    fn find_constant(&mut self, after: &[Vec<usize>]) {
        loop {
            let known: Vec<usize> = (0..self.constant.len())
                .filter(|&table| self.constant[table])
                .collect();
            let found = (0..self.constant.len()).find(|&table| {
                !self.constant[table]
                    && after[table].iter().all(|&other| self.constant[other])
                    && self.indexes(table).iter().any(|(columns, unique, _)| {
                        *unique
                            && columns
                                .iter()
                                .all(|&column| self.is_known((table, column), &known))
                    })
            });
            match found {
                Some(table) => self.constant[table] = true,
                None => return,
            }
        }
    }

    /// The cheapest order of the tables of `left`, after those of `order`.
    fn search(
        &self,
        left: &[usize],
        after: &[Vec<usize>],
        order: &mut Vec<usize>,
        cost: f64,
        prefix: f64,
        best: &mut (f64, Vec<usize>),
    ) -> Result<(), SqlError> {
        if cost + 1e-9 >= best.0 {
            return Ok(());
        }
        if order.len() == self.constant.len() {
            *best = (cost, order.clone());
            return Ok(());
        }
        // As `optimizer_prune_level` has it: a table is not tried where one before it here gave
        // no more rows at no more cost.
        let (mut fewest_rows, mut least_cost) = (f64::INFINITY, f64::INFINITY);
        for &table in left {
            if order.contains(&table) || !after[table].iter().all(|other| order.contains(other)) {
                continue;
            }
            let access = self.access(table, order, prefix)?;
            let (rows, total) = (prefix * access.rows, cost + access.cost);
            if fewest_rows <= rows + 1e-9 && least_cost <= total + 1e-9 {
                continue;
            }
            let waits = self.terms.equal.iter().any(|&(a, b, _)| {
                [(a, b), (b, a)].iter().any(|&(own, other)| {
                    own.0 == table
                        && other.0 != table
                        && !order.contains(&other.0)
                        && self.indexes(table).iter().any(|index| index.0[0] == own.1)
                })
            });
            if fewest_rows >= rows && least_cost >= total && (!waits || access.rows < 2.0) {
                (fewest_rows, least_cost) = (rows, total);
            }
            order.push(table);
            self.search(left, after, order, total, rows, best)?;
            order.pop();
            // With many tables only the first one that fits is tried.
            if left.len() > 7 && best.0.is_finite() {
                break;
            }
        }
        Ok(())
    }
}

/// The order in which MySQL reads the tables, as its optimizer chooses it for small tables.
fn join_order(
    scope: &QueryScope,
    stmt: &MultiDeleteStmt<'_>,
    table_rows: &[Option<Vec<KeyedRow>>],
    joined: &[crate::exec::KeyedJoinRow],
    targets: &[usize],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<JoinOrder, SqlError> {
    let count = scope.tables.len();
    let mut terms = Terms {
        scope,
        tests: Vec::new(),
        equal: Vec::new(),
        rejects_null: Vec::new(),
    };
    if let Some(condition) = &stmt.where_clause {
        terms.add(condition, None);
    }
    // An outer join whose `NULL` rows the condition drops is an inner join.
    let rejected = terms.rejects_null.clone();
    let mut after: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut left_inner = Vec::new();
    for (at, join) in stmt.joins.iter().enumerate() {
        let table = at + 1;
        let mut only = None;
        match join.join_type {
            JoinType::Left if !rejected.contains(&table) => {
                after[table] = (0..table).collect();
                left_inner.push(table);
                only = Some(table);
            }
            JoinType::Right if !(0..table).any(|other| rejected.contains(&other)) => {
                for (other, after) in after.iter_mut().enumerate().take(table) {
                    after.push(table);
                    left_inner.push(other);
                }
            }
            _ => {}
        }
        if join.straight {
            after[table] = (0..table).collect();
        }
        if let Some(on) = &join.on {
            terms.add(on, only);
        }
        for name in &join.using_cols {
            let column = |table: usize| {
                let found = scope.tables[table].schema.find_column(&name.name);
                found.map(|(column, _)| (table, column))
            };
            if let (Some(a), Some(b)) = ((0..table).find_map(column), column(table)) {
                terms.equal.push((a, b, only));
            }
        }
    }
    let mut read = vec![BTreeSet::new(); count];
    let conditions = stmt.joins.iter().filter_map(|join| join.on.as_ref());
    for condition in conditions.chain(&stmt.where_clause) {
        terms.note_columns(&mut condition.clone(), &mut read);
    }
    for &(a, b, _) in &terms.equal {
        read[a.0].insert(a.1);
        read[b.0].insert(b.1);
    }
    let rows = (0..count)
        .map(|table| match table_rows.get(table) {
            Some(Some(rows)) => rows.iter().map(|(_, row)| row.as_slice()).collect(),
            _ => {
                let columns = scope.tables[table].col_offset
                    ..scope.tables[table].col_offset + scope.tables[table].schema.columns.len();
                let found: BTreeMap<_, _> = (joined.iter())
                    .map(|j| (&j.keys[table], &j.row[columns.clone()]))
                    .collect();
                found.into_values().collect()
            }
        })
        .collect();
    let mut planner = Planner {
        terms,
        rows,
        ctx,
        params,
        total_cols: scope.total_cols,
        constant: vec![false; count],
        read,
    };
    planner.find_constant(&after);
    let mut order: Vec<usize> = (0..count).filter(|&t| planner.constant[t]).collect();
    let constants = order.len();
    // MySQL tries the tables with fewer rows first, and keeps the first of the cheapest orders.
    let mut left = Vec::new();
    for table in (0..count).filter(|&t| !planner.constant[t]) {
        let alone = planner.access(table, &order, 1.0)?;
        left.push((alone.found, table));
    }
    left.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
    let left: Vec<usize> = left.into_iter().map(|(_, table)| table).collect();
    let mut best = (f64::INFINITY, Vec::new());
    planner.search(&left, &after, &mut order, 0.0, 1.0, &mut best)?;
    let slots = if best.1.is_empty() {
        (0..count).collect()
    } else {
        best.1
    };
    // No row is deleted at once where a table of the targets is in the join twice.
    let twice = targets.iter().any(|&target| {
        let name = &scope.tables[target].table_name;
        (scope.tables.iter())
            .filter(|table| &table.table_name == name)
            .count()
            > 1
    });
    let immediate = match twice {
        true => Vec::new(),
        false => slots.iter().take(constants + 1).copied().collect(),
    };
    Ok(JoinOrder {
        slots,
        immediate,
        left_inner,
    })
}
