//! How much of the rows of an `INSERT ... SELECT` MySQL has computed before it stores the first one
//! and runs its triggers. It reads, computes and stores row by row, unless the rows go through a
//! temporary table: then a value that depends on the row cannot follow the user variables that the
//! triggers of the rows before it set.

use super::*;
use crate::ast::{BinaryOp, OrderByItem, SortDirection, WindowFunc, WindowSpec};
use crate::exec::{any_part, expr_any, has_part, query_has_part};

/// What is in the temporary table with the rows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Buffered {
    /// There is none.
    Nothing,
    /// What the values need of each row. An aggregate or a window function comes from it, and what
    /// is computed with its result is computed for the row that is stored.
    Parts,
    /// The values themselves.
    Values,
}

/// The one table that a query reads, directly or as a view or derived table that MySQL merges.
struct OneTable {
    schema: TableSchema,
    /// The columns that the query sees, and what they are in the table.
    columns: Vec<(String, Option<usize>)>,
    /// The query, or one between it and the table, leaves out rows.
    is_filtered: bool,
}

/// Where a query takes its rows from.
enum Source {
    /// Several tables, also through a subquery that MySQL turns into a join.
    Join,
    Table(Box<OneTable>),
    /// Something else that is read from start to end, such as a temporary table.
    Other,
}

/// How a query computes its rows, and which user variables it assigns.
pub(super) struct Buffering {
    mode: Buffered,
    assigned: Vec<String>,
    /// The temporary table is one that groups the rows or takes out repeated ones. MySQL then
    /// assigns a variable again with the value in the table when it takes a row from it.
    pub(super) reassigns: bool,
}

impl Session {
    /// How MySQL computes the rows of `query`, whose statement reads the table that it writes if
    /// `reads_target`. Where that depends on what the optimizer finds out about the data, the
    /// values are computed first. `None` if all values are, also those that read no row.
    pub(super) fn buffering(&self, query: &QueryBody<'_>, reads_target: bool) -> Option<Buffering> {
        let QueryBody::Select(select) = query else {
            return None;
        };
        let assigned = RefCell::new(Vec::new());
        query_has_part(query, &|kind| {
            if let ExprKind::AssignUserVar { name, .. } = kind {
                assigned.borrow_mut().push(name.to_lowercase());
            }
            false
        });
        let (mode, reassigns) = self.buffered_rows(select, reads_target);
        Some(Buffering {
            mode,
            assigned: assigned.into_inner(),
            reassigns,
        })
    }

    /// Whether MySQL reads a row of `select`, computes it and stores it before it reads the next
    /// one: there is no temporary table, and no sort that reads all rows first.
    pub(super) fn reads_row_by_row(&self, select: &SelectStmt<'_>, buffering: &Buffering) -> bool {
        if buffering.mode != Buffered::Nothing {
            return false;
        }
        if select.order_by.iter().all(|item| is_fixed(&item.expr)) {
            return true;
        }
        // The primary key gives the rows of one table in its order.
        let Source::Table(table) = self.source_of(select, &[]) else {
            return false;
        };
        select.order_by.iter().enumerate().all(|(at, item)| {
            item.direction == SortDirection::Asc
                && (table.column(&item.expr))
                    .is_some_and(|column| table.schema.pk_columns.get(at) == Some(&column))
        })
    }

    /// What is in the temporary table, and whether it is one that groups or takes out rows.
    fn buffered_rows(&self, select: &SelectStmt<'_>, reads_target: bool) -> (Buffered, bool) {
        let source = self.source_of(select, &[]);
        let is_sorted = select.order_by.iter().any(|item| !is_fixed(&item.expr));
        let is_grouped = !select.group_by.is_empty();
        let has_window = |test: &dyn Fn(WindowFunc, &WindowSpec<'_>) -> bool| {
            let is_wanted = |kind: &ExprKind<'_>| matches!(kind, ExprKind::Window { func, over, .. } if test(*func, over));
            values(select).any(|expr| expr_any(expr, &is_wanted))
        };
        let has_windows = has_window(&|_, _| true);
        let sorts_windows =
            has_window(&|_, over| !over.partition_by.is_empty() || !over.order_by.is_empty());
        let is_kept_at_the_end = reads_target || select.buffer_result;
        // Rows that have a key of the one table among their columns are all different already.
        let is_distinct = select.distinct
            && !matches!(&source, Source::Table(table) if !has_windows && !is_grouped && selects_key(select, table));
        let reassigns = is_distinct
            || is_grouped
                && !matches!(&source, Source::Table(table) if is_grouped_by_key(select, table, is_sorted));
        if is_distinct
            || (has_windows && (is_kept_at_the_end || is_sorted && (sorts_windows || is_grouped)))
        {
            return (Buffered::Values, reassigns);
        }
        // These need no other row than the one they are at.
        let looks_around = has_window(&|func, _| {
            !matches!(
                func,
                WindowFunc::RowNumber | WindowFunc::Rank | WindowFunc::DenseRank
            )
        });
        if is_kept_at_the_end || looks_around {
            return (Buffered::Parts, reassigns);
        }
        let is_kept = match &source {
            Source::Join => is_sorted || sorts_windows || is_grouped,
            _ if is_grouped && has_windows => true,
            _ if select.rollup => is_sorted,
            Source::Table(table) if is_grouped => !is_grouped_by_key(select, table, is_sorted),
            Source::Other if is_grouped => true,
            _ => select.order_by.iter().any(|item| is_random(&item.expr)),
        };
        if is_kept {
            (Buffered::Parts, reassigns)
        } else {
            (Buffered::Nothing, false)
        }
    }

    /// `with` are the `WITH` tables around `select`.
    fn source_of(&self, select: &SelectStmt<'_>, with: &[&CteDef<'_>]) -> Source {
        if select.where_clause.as_ref().is_some_and(is_join) {
            return Source::Join;
        }
        let Some(from) = &select.from else {
            return Source::Other;
        };
        // MySQL reads a table of one constant row first, so it does not make a join.
        let mut tables = std::iter::once(from)
            .chain(select.joins.iter().map(|join| &join.table))
            .filter(|table| !is_constant(table));
        let from = tables.next().unwrap_or(from);
        if tables.next().is_some() {
            return Source::Join;
        }
        let with: Vec<&CteDef<'_>> = with.iter().copied().chain(&select.ctes).collect();
        let mut source = match &from.source {
            TableSource::Derived(query) => self.source_of_derived(query, &[], &with),
            TableSource::Named { schema, name } => {
                let is_this = |cte: &&CteDef<'_>| cte.name.name.eq_ignore_ascii_case(&name.name);
                match with.iter().rposition(is_this).filter(|_| schema.is_none()) {
                    Some(at) => {
                        let names: Vec<&str> =
                            with[at].columns.iter().map(|c| c.name.as_ref()).collect();
                        self.source_of_derived(&with[at].query, &names, &with[..at])
                    }
                    None => self.source_of_named(schema.as_ref(), name),
                }
            }
        };
        if let Source::Table(table) = &mut source {
            table.is_filtered |= select.where_clause.is_some() || !from.index_hints.is_empty();
        }
        source
    }

    fn source_of_named(&self, schema: Option<&Ident<'_>>, name: &Ident<'_>) -> Source {
        let table = QualifiedTable {
            schema: schema.cloned(),
            table: name.clone(),
        };
        if let Ok((_, _, schema)) = self.lookup_table_schema(&table, false) {
            let columns = schema.columns.iter().enumerate();
            return Source::Table(Box::new(OneTable {
                columns: columns.map(|(i, c)| (c.name.clone(), Some(i))).collect(),
                schema,
                is_filtered: false,
            }));
        }
        let db = table.schema_name().or(self.config.database.as_deref());
        if let Some((_, view)) = db.and_then(|db| self.lookup_view_def_in_db(db, &name.name))
            && !view.temptable
            && let Ok(body) = parse_query_body_standalone(&view.definition_sql, &self.config)
        {
            let names: Vec<&str> = view.columns.iter().map(String::as_str).collect();
            return self.source_of_derived(&body, &names, &[]);
        }
        Source::Other
    }

    /// The source of a query that reads all rows of `query`, whose columns have the names `names`
    /// if there are any.
    fn source_of_derived(
        &self,
        query: &QueryBody<'_>,
        names: &[&str],
        with: &[&CteDef<'_>],
    ) -> Source {
        let QueryBody::Select(select) = query else {
            return Source::Other;
        };
        if !crate::exec::is_merged(query) {
            return Source::Other;
        }
        let mut source = self.source_of(select, with);
        if let Source::Table(table) = &mut source {
            let mut columns = Vec::new();
            for item in &select.projection {
                match item {
                    SelectProjectionItem::Wildcard { .. } => {
                        columns.extend(table.columns.iter().cloned());
                    }
                    SelectProjectionItem::Expr {
                        expr,
                        alias,
                        raw_text,
                    } => {
                        let name = match (alias, &expr.kind) {
                            (Some(alias), _) => &alias.name,
                            (None, ExprKind::Column { column, .. }) => &column.name,
                            (None, _) => raw_text,
                        };
                        columns.push((name.to_string(), table.column(expr)));
                    }
                }
            }
            for (column, name) in columns.iter_mut().zip(names) {
                column.0 = (*name).to_owned();
            }
            table.columns = columns;
        }
        source
    }

    /// Whether the part `expr` of a value is in the temporary table with the rows.
    pub(super) fn is_buffered(&self, expr: &Expr<'_>, buffering: &Buffering) -> bool {
        match buffering.mode {
            Buffered::Nothing => false,
            Buffered::Parts => {
                !expr_any(expr, &is_reduced) && self.depends_on_row(expr, &buffering.assigned)
            }
            Buffered::Values => {
                expr_any(expr, &is_reduced) || self.depends_on_row(expr, &buffering.assigned)
            }
        }
    }

    /// Whether the value of `expr` can be another one for each row, so that it is in the temporary
    /// table. For MySQL that is not so if it only reads user variables that the query does not
    /// assign, and no table. A subquery without a table and without a column of the row is not in
    /// the temporary table: it runs when the row is taken from it, even if it assigns variables.
    fn depends_on_row(&self, expr: &Expr<'_>, assigned: &[String]) -> bool {
        let reads_row = |part: &Expr<'_>| match &part.kind {
            ExprKind::Column { .. }
            | ExprKind::MatchAgainst { .. }
            | ExprKind::AssignUserVar { .. } => true,
            ExprKind::UserVar(name) => assigned.contains(&name.to_lowercase()),
            ExprKind::ScalarSubquery(query) => match selected(query) {
                Some(selected) => any_part(selected, &|part| match &part.kind {
                    ExprKind::Column { .. } => true,
                    kind => is_random_call(kind),
                }),
                None => query_has_part(query, &is_user_var) || self.reads_outer_columns(part),
            },
            ExprKind::Exists { query, .. }
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => {
                query_has_part(query, &is_user_var) || self.reads_outer_columns(part)
            }
            kind => is_random_call(kind),
        };
        any_part(expr, &reads_row)
    }

    /// Whether `expr` is a subquery that MySQL runs for the first row only, and whose derived table
    /// assigns variables: the row sees them from there on, so it has to run then.
    pub(super) fn assigns_once(&self, expr: &Expr<'_>, buffering: &Buffering) -> bool {
        let ExprKind::ScalarSubquery(query) = &expr.kind else {
            return false;
        };
        buffering.mode == Buffered::Nothing
            && query_has_part(query, &|kind| {
                matches!(kind, ExprKind::AssignUserVar { .. })
            })
            && !self.reads_outer_columns(expr)
            && buffering.reads_vars_once(expr, self)
    }

    pub(super) fn reads_outer_columns(&self, subquery: &Expr<'_>) -> bool {
        let mut found = false;
        let mut note = |name: &mut Expr<'_>, _| {
            found |= matches!(name.kind, ExprKind::Column { .. });
            Ok(())
        };
        let is_known = self.each_outer_name(&mut subquery.clone(), &mut note);
        found || is_known.is_err()
    }
}

impl Buffering {
    /// Whether the subquery `expr` reads user variables where MySQL reads them only for the first
    /// row: outside its select list. It keeps the rows of a derived table, and the plan with the
    /// values in `WHERE`, but there it reads those again that the query assigns.
    pub(super) fn reads_vars_once(&self, expr: &Expr<'_>, sess: &Session) -> bool {
        match &expr.kind {
            ExprKind::ScalarSubquery(query)
            | ExprKind::Exists { query, .. }
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => {
                // A derived table of a subquery that reads the row is made again for each.
                self.is_read_once(query, sess.reads_outer_columns(expr))
            }
            _ => false,
        }
    }

    fn is_read_once(&self, query: &QueryBody<'_>, reads_row: bool) -> bool {
        let select = match query {
            QueryBody::Select(select) => select,
            QueryBody::Union(union) => {
                return (union.ctes.iter()).any(|cte| query_has_part(&cte.query, &is_user_var))
                    || self.is_read_once(&union.first, reads_row)
                    || union
                        .branches
                        .iter()
                        .any(|branch| self.is_read_once(&branch.body, reads_row));
            }
        };
        // One that reads a variable which the query assigns runs for each row.
        let is_assigned = |kind: &ExprKind<'_>| matches!(kind, ExprKind::UserVar(name) if self.assigned.contains(&name.to_lowercase()));
        let is_run_again = query_has_part(query, &is_assigned);
        let reads_vars = |expr: &Expr<'_>| {
            !is_run_again && has_part(expr, &|kind| matches!(kind, ExprKind::UserVar(_)))
        };
        let is_derived = |table: &TableRef<'_>| matches!(&table.source, TableSource::Derived(query) if query_has_part(query, &is_user_var));
        let is_of_group = |kind: &ExprKind<'_>| {
            matches!(
                kind,
                ExprKind::Column { .. } | ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
            )
        };
        (select.ctes.iter()).any(|cte| query_has_part(&cte.query, &is_user_var))
            || !reads_row
                && (select.from.iter())
                    .chain(select.joins.iter().map(|join| &join.table))
                    .any(is_derived)
            || (select.joins.iter())
                .filter_map(|join| join.on.as_ref())
                .chain(&select.where_clause)
                .chain(&select.group_by)
                .any(reads_vars)
            || (select.having.as_ref())
                .is_some_and(|having| reads_vars(having) && !expr_any(having, &is_of_group))
            || values(select).chain(&select.having).any(|expr| {
                any_part(expr, &|part| match &part.kind {
                    ExprKind::ScalarSubquery(query)
                    | ExprKind::Exists { query, .. }
                    | ExprKind::InSubquery { query, .. }
                    | ExprKind::QuantifiedSubquery { query, .. } => {
                        self.is_read_once(query, reads_row)
                    }
                    _ => false,
                })
            })
    }
}

impl OneTable {
    /// The column that `expr` names.
    fn column(&self, expr: &Expr<'_>) -> Option<usize> {
        let ExprKind::Column { column, .. } = &expr.kind else {
            return None;
        };
        let (_, at) =
            (self.columns.iter()).find(|(name, _)| name.eq_ignore_ascii_case(&column.name))?;
        *at
    }
}

/// Whether `table` is a derived table of the one row that a query without a table gives.
fn is_constant(table: &TableRef<'_>) -> bool {
    matches!(&table.source, TableSource::Derived(query) if matches!(&**query, QueryBody::Select(select)
        if select.from.is_none() && select.where_clause.is_none() && select.limit.is_none()))
}

/// Whether `select` has the columns of a key of `table` among its own, so that no two of its rows
/// are alike.
fn selects_key(select: &SelectStmt<'_>, table: &OneTable) -> bool {
    let schema = &table.schema;
    let selected: Vec<usize> = (select.projection.iter())
        .filter_map(|item| match item {
            SelectProjectionItem::Expr { expr, .. } => table.column(expr),
            SelectProjectionItem::Wildcard { .. } => None,
        })
        .collect();
    let has_key = |key: &[usize]| {
        !key.is_empty()
            && (key.iter()).all(|&c| schema.columns[c].not_null && selected.contains(&c))
    };
    has_key(&schema.pk_columns)
        || schema
            .indexes
            .iter()
            .filter(|index| index.unique)
            .any(|index| {
                let columns: Option<Vec<usize>> = (index.key_parts.iter())
                    .map(|part| match part {
                        IndexKeyPart::Column {
                            col_idx,
                            prefix_len: None,
                        } => Some(*col_idx),
                        _ => None,
                    })
                    .collect();
                columns.is_some_and(|columns| has_key(&columns))
            })
}

pub(super) fn is_user_var(kind: &ExprKind<'_>) -> bool {
    matches!(kind, ExprKind::UserVar(_) | ExprKind::AssignUserVar { .. })
}

/// A call that gives another value each time.
fn is_random_call(kind: &ExprKind<'_>) -> bool {
    const RANDOM: [&str; 7] = [
        "RAND",
        "UUID",
        "UUID_SHORT",
        "RANDOM_BYTES",
        "SYSDATE",
        "SLEEP",
        "BENCHMARK",
    ];
    matches!(kind, ExprKind::FuncCall { name, .. } if RANDOM.iter().any(|f| f.eq_ignore_ascii_case(name)))
}

/// What a subquery without a table gives, which is its value, too.
fn selected<'q, 'e>(query: &'q QueryBody<'e>) -> Option<&'q Expr<'e>> {
    let QueryBody::Select(select) = query else {
        return None;
    };
    let reads_vars = |expr: &Expr<'_>| has_part(expr, &is_user_var);
    let is_plain = select.from.is_none()
        && select.having.is_none()
        && select.group_by.is_empty()
        && !select.where_clause.as_ref().is_some_and(reads_vars);
    match &select.projection[..] {
        [SelectProjectionItem::Expr { expr, .. }] if is_plain => Some(expr),
        _ => None,
    }
}

/// The expressions in the select list and after `ORDER BY`.
fn values<'s, 'a>(select: &'s SelectStmt<'a>) -> impl Iterator<Item = &'s Expr<'a>> {
    let selected = select.projection.iter().filter_map(|item| match item {
        SelectProjectionItem::Expr { expr, .. } => Some(expr),
        SelectProjectionItem::Wildcard { .. } => None,
    });
    selected.chain(select.order_by.iter().map(|item| &item.expr))
}

/// Whether the value comes from more rows than one, through an aggregate or a window.
fn is_reduced(kind: &ExprKind<'_>) -> bool {
    matches!(
        kind,
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } | ExprKind::Window { .. }
    )
}

/// Whether rows that are sorted by `expr` stay as they are.
fn is_fixed(expr: &Expr<'_>) -> bool {
    let is_other = |kind: &ExprKind<'_>| {
        matches!(
            kind,
            ExprKind::Column { .. }
                | ExprKind::MatchAgainst { .. }
                | ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::Window { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
        ) || is_random_call(kind)
    };
    expr.positional_literal().is_none() && !expr_any(expr, &is_other)
}

/// Whether rows that are sorted by `expr` need a temporary table even if there is one table, as
/// MySQL must not compute the value twice.
fn is_random(expr: &Expr<'_>) -> bool {
    let test = |kind: &ExprKind<'_>| match kind {
        ExprKind::ScalarSubquery(query) => match selected(query) {
            Some(selected) => is_random(selected),
            None => query_has_part(query, &is_user_var),
        },
        ExprKind::Exists { query, .. }
        | ExprKind::InSubquery { query, .. }
        | ExprKind::QuantifiedSubquery { query, .. } => query_has_part(query, &is_user_var),
        kind => is_random_call(kind),
    };
    expr_any(expr, &test)
}

/// Whether MySQL can turn a condition of `WHERE` into a join.
fn is_join(condition: &Expr<'_>) -> bool {
    match &condition.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => is_join(left) || is_join(right),
        ExprKind::Not(condition) => is_join(condition),
        ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. } => true,
        _ => false,
    }
}

/// Whether the groups of `select` come from `table` one after the other: because each row is one,
/// or in the order of an index, which has to be the order of the result, too.
fn is_grouped_by_key(select: &SelectStmt<'_>, table: &OneTable, is_sorted: bool) -> bool {
    let schema = &table.schema;
    let Some(group) = (select.group_by.iter())
        .map(|expr| table.column(expr))
        .collect::<Option<Vec<usize>>>()
    else {
        return false;
    };
    let primary = &schema.pk_columns;
    let indexes = schema.indexes.iter().filter_map(|index| {
        let extra = schema.index_extra(&index.name);
        let is_usable = index.kind == IndexKind::BTree
            && !extra.is_some_and(|extra| extra.invisible || extra.descending != 0);
        let columns: Option<Vec<usize>> = (index.key_parts.iter())
            .map(|part| match part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len: None,
                } => Some(*col_idx),
                _ => None,
            })
            .collect();
        Some((index.unique, columns.filter(|_| is_usable)?))
    });
    let is_reduced = |kind: &ExprKind<'_>| {
        matches!(
            kind,
            ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. }
        )
    };
    let is_reduced = values(select)
        .chain(&select.having)
        .any(|expr| expr_any(expr, &is_reduced));
    let has_key = |key: &[usize]| {
        !key.is_empty() && (key.iter()).all(|&c| schema.columns[c].not_null && group.contains(&c))
    };
    if !is_reduced
        && (has_key(primary)
            || (indexes.clone()).any(|(is_unique, columns)| is_unique && has_key(&columns)))
    {
        return !select.order_by.iter().any(|item| is_random(&item.expr));
    }
    let is_alias = |expr: &Expr<'_>| {
        matches!(&expr.kind, ExprKind::Column { table: None, column, .. }
            if select.projection.iter().any(|item| matches!(item, SelectProjectionItem::Expr { alias: Some(alias), .. }
                if alias.name.eq_ignore_ascii_case(&column.name))))
    };
    let is_in_order = |(at, item): (usize, &OrderByItem<'_>)| {
        item.direction == SortDirection::Asc
            && !is_alias(&item.expr)
            && (table.column(&item.expr)).is_some_and(|column| group.get(at) == Some(&column))
    };
    let keeps_order = !is_sorted || select.order_by.iter().enumerate().all(is_in_order);
    keeps_order
        && !table.is_filtered
        && (primary.starts_with(&group)
            || indexes.into_iter().any(|(_, mut columns)| {
                // The primary key comes after the columns of an index.
                columns.extend(primary);
                columns.starts_with(&group)
            }))
}
