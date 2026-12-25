//! The columns that `MATCH ... AGAINST` searches. They are those of a table with a full-text index,
//! or of a view, derived table or CTE that hands on such columns.

use super::*;
use crate::stmt_env;
use crate::types::SearchedColumn;

/// The columns of one `MATCH`.
pub(super) struct Searched<'s> {
    /// The table in the scope, and the positions of the columns in it.
    pub(super) table: usize,
    columns: Vec<usize>,
    /// Where the columns of a view, derived table or CTE come from. Empty for a table.
    origins: Vec<&'s SearchedColumn>,
    /// The position of the index in its table.
    pub(super) index: usize,
}

impl Searched<'_> {
    /// Whether the table of the scope is the one with the index.
    pub(super) const fn is_direct(&self) -> bool {
        self.origins.is_empty()
    }

    /// The score of each text that the query finds.
    fn scores(
        &self,
        bt: &BoundTable,
        query: &str,
        mode: FulltextMode,
        store: &mut QueryStore<'_>,
        ctx: EvalCtx<'_>,
    ) -> Result<HashMap<Vec<Option<String>>, f64>, SqlError> {
        let (db, name) = match self.origins.first() {
            Some(origin) => (origin.db.as_deref(), &origin.table),
            None => (bt.db_name.as_deref(), &bt.table_name),
        };
        let key = store.table_key_of(db, name);
        let hits = store.eval_fulltext_for_table(&key, self.index, query, mode, ctx)?;
        let scores = hits.into_iter().map(|(_, row, score)| {
            let texts = match self.is_direct() {
                true => texts(self.columns.iter().map(|&column| row.get(column))),
                false => texts(self.origins.iter().map(|origin| row.get(origin.column))),
            };
            (texts, score)
        });
        Ok(scores.collect())
    }
}

/// What the score of a row depends on.
fn texts<'v>(values: impl Iterator<Item = Option<&'v Value>>) -> Vec<Option<String>> {
    let text = |value: Option<&Value>| match value {
        Some(Value::Text(text)) => Some(text.clone()),
        _ => None,
    };
    values.map(text).collect()
}

pub(super) fn wrong_arguments(to: &str, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1210,
        "HY000",
        format!("Incorrect arguments to {to}"),
        Some(span),
    )
}

/// The places of the columns as the tables of the scope and the positions in them, or `None` if one
/// is of an outer query.
fn places(
    columns: &[ColumnRefAst<'_>],
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
    context: &str,
) -> Result<Option<Vec<(usize, usize)>>, SqlError> {
    let mut places = Vec::with_capacity(columns.len());
    let mut is_outer = false;
    for ColumnRefAst {
        schema,
        table,
        column,
    } in columns
    {
        let found = match scope {
            Some(scope) => scope
                .resolve_column_or_coalesced(schema.as_ref(), table.as_ref(), column, context)
                .map(|found| match found {
                    ResolvedCol::Physical {
                        table_idx,
                        local_idx,
                        ..
                    } => (table_idx, local_idx),
                    ResolvedCol::Coalesced(i) => scope.coalesced_cols[i].phys_locs[0],
                }),
            None => Err(SqlError::unknown_column(
                &format_qualified_col(schema.as_ref(), table.as_ref(), column),
                context,
                Some(column.span),
            )),
        };
        match (found, outer) {
            (Ok(place), _) => places.push(place),
            (Err(err), Some(outer))
                if err.errno != 1052
                    && (outer.resolve_column_type(
                        schema.as_ref(),
                        table.as_ref(),
                        column,
                        context,
                    )?)
                    .is_some() =>
            {
                is_outer = true;
            }
            (Err(err), _) => return Err(err),
        }
    }
    Ok((!is_outer).then_some(places))
}

/// Finds the index for the columns at `places` of the scope.
fn index_for<'s>(
    places: &[(usize, usize)],
    scope: &'s QueryScope,
    span: Span,
) -> Result<Searched<'s>, SqlError> {
    let wrong = || wrong_arguments("MATCH", span);
    let missing = || SqlError::no_fulltext_index(Some(span));
    let &(table, _) = places.first().ok_or_else(missing)?;
    if places.iter().any(|&(other, _)| other != table) {
        return Err(wrong());
    }
    let bt = &scope.tables[table];
    let columns: Vec<usize> = places.iter().map(|&(_, column)| column).collect();
    let searched = |&column: &usize| {
        let extra = bt.schema.columns[column].extra.as_deref();
        extra.and_then(|extra| extra.searched.as_deref())
    };
    let origins: Option<Vec<_>> = columns.iter().map(searched).collect();
    let (schema, origins) = match &bt.source {
        // The columns of a view that a statement writes to have origins, too.
        BoundTableSource::UserTable if origins.is_none() => (&bt.schema, Vec::new()),
        BoundTableSource::VirtualTable => return Err(missing()),
        _ => {
            // A new view is checked without looking into the views that it reads.
            if bt.schema.extra.as_ref().is_some_and(|extra| extra.kept) || stmt_env::get().new_view
            {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1214,
                    "HY000",
                    "The used table type doesn't support FULLTEXT indexes",
                    Some(span),
                ));
            }
            let origins = origins.ok_or_else(missing)?;
            let first = origins[0];
            if origins.iter().any(|other| other.places != first.places) {
                return Err(wrong());
            }
            (&first.schema, origins)
        }
    };
    let of_table: Vec<usize>;
    let searched = if origins.is_empty() {
        &columns
    } else {
        of_table = origins.iter().map(|origin| origin.column).collect();
        &of_table
    };
    let index = fulltext::find_matching_fulltext_index(schema, searched)
        .filter(|&position| !hints::is_hidden(schema, &schema.indexes[position]))
        .ok_or_else(missing)?;
    Ok(Searched {
        table,
        columns,
        origins,
        index,
    })
}

/// The columns of a `MATCH` that has been checked.
pub(super) fn find<'s>(
    columns: &[ColumnRefAst<'_>],
    scope: Option<&'s QueryScope>,
    span: Span,
    context: &str,
) -> Result<Searched<'s>, SqlError> {
    match (places(columns, scope, None, context)?, scope) {
        (Some(places), Some(scope)) => index_for(&places, scope, span),
        _ => Err(SqlError::no_fulltext_index(Some(span))),
    }
}

/// Checks the columns and what they are searched for, in the order of MySQL. `validate` checks the
/// query as an expression.
#[allow(clippy::too_many_arguments)]
pub(super) fn check(
    (columns, query): (&[ColumnRefAst<'_>], &Expr<'_>),
    span: Span,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
    context: &str,
    validate: impl FnOnce() -> Result<(), SqlError>,
    is_repeatable: impl Fn(&QueryBody<'_>) -> bool,
) -> Result<(), SqlError> {
    let places = places(columns, scope, outer, context)?;
    if let (Some(places), Some(scope), None) = (&places, scope, outer) {
        for (&(table, _), column) in places.iter().zip(columns) {
            scope.log_place(table, column.column.span);
        }
    }
    validate()?;
    if !is_constant(query, scope, outer, context, &is_repeatable) {
        return Err(wrong_arguments("AGAINST", span));
    }
    match (places, scope) {
        (Some(places), Some(scope)) => index_for(&places, scope, span).map(drop),
        _ => Err(wrong_arguments("MATCH", span)),
    }
}

/// Whether the query is the same for all rows. `is_repeatable` says it of a subquery.
fn is_constant(
    query: &Expr<'_>,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
    context: &str,
    is_repeatable: &dyn Fn(&QueryBody<'_>) -> bool,
) -> bool {
    !scan::expr_any(query, &|kind| match kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            // What neither knows is a column of the row of a trigger.
            let (schema, table) = (schema.as_deref(), table.as_ref());
            scope.is_some_and(|scope| {
                let found = scope.resolve_column_or_coalesced(schema, table, column, context);
                found.is_ok()
            }) || outer.is_some_and(|outer| {
                let found = outer.resolve_column_type(schema, table, column, context);
                matches!(found, Ok(Some(_)))
            })
        }
        ExprKind::Aggregate { .. }
        | ExprKind::GroupConcat { .. }
        | ExprKind::Window { .. }
        | ExprKind::SelectRef(_)
        | ExprKind::MatchAgainst { .. } => true,
        ExprKind::FuncCall { name, args } => functions::is_volatile(name, args.len()),
        ExprKind::ScalarSubquery(query)
        | ExprKind::Exists { query, .. }
        | ExprKind::InSubquery { query, .. }
        | ExprKind::QuantifiedSubquery { query, .. } => !is_repeatable(query),
        _ => false,
    })
}

/// How well the row `src` fits `query`.
pub(super) fn score(
    searched: &Searched<'_>,
    (query, mode, span): (String, FulltextMode, Span),
    scope: &QueryScope,
    src: EvalSource<'_>,
    sq: &mut SubqueryExecCtx<'_, '_>,
    ctx: EvalCtx<'_>,
) -> Result<f64, SqlError> {
    let bt = &scope.tables[searched.table];
    let cache_key = (span.start, span.end);
    let is_known = matches!(
        sq.cache.get(&cache_key),
        Some(CachedSubquery::Fulltext {
            table_idx,
            idx_pos,
            mode: of_mode,
            query_str,
            ..
        }) if (*table_idx, *idx_pos, *of_mode) == (searched.table, searched.index, mode)
            && *query_str == query
    );
    if !is_known {
        let scores_by_doc = searched.scores(bt, &query, mode, sq.store, ctx)?;
        sq.cache.insert(
            cache_key,
            CachedSubquery::Fulltext {
                table_idx: searched.table,
                idx_pos: searched.index,
                mode,
                query_str: query,
                scores_by_doc,
            },
        );
    }
    let Some(CachedSubquery::Fulltext { scores_by_doc, .. }) = sq.cache.get(&cache_key) else {
        unreachable!();
    };
    let row = match src.base() {
        BaseEvalSource::Row(row) => Some(row),
        BaseEvalSource::Group(rows) => rows.first().map(Vec::as_slice),
        BaseEvalSource::None => None,
    };
    let values = (searched.columns.iter()).map(|column| row?.get(bt.col_offset + column));
    Ok(scores_by_doc.get(&texts(values)).copied().unwrap_or(0.0))
}

/// What a derived table with the column `col` of `bt` has to know for a search in it.
pub(super) fn origin(bt: &BoundTable, col: &ColumnDef) -> Option<Arc<SearchedColumn>> {
    if let Some(searched) = col.extra.as_ref().and_then(|extra| extra.searched.as_ref()) {
        let mut searched = SearchedColumn::clone(searched);
        searched.places.push(bt.col_offset);
        return Some(Arc::new(searched));
    }
    if !col.col_type.is_text_like()
        || !bt.is_user_table()
        || !bt.schema.indexes.iter().any(IndexDef::is_fulltext)
    {
        return None;
    }
    let column = bt
        .schema
        .columns
        .iter()
        .position(|c| std::ptr::eq(c, col))?;
    Some(Arc::new(SearchedColumn {
        db: bt.db_name.clone(),
        table: bt.table_name.clone(),
        schema: Arc::clone(&bt.schema),
        column,
        places: vec![bt.col_offset],
    }))
}
