//! The columns of `CREATE TABLE ... SELECT`.
//!
//! A column that is read straight from a table keeps its definition, apart from keys,
//! `AUTO_INCREMENT` and the expression of a generated column. Any other column takes the type of
//! the result.

use super::ctas_types::{Shape, Shapes, Source};
use super::*;
use crate::ast::{CreateSource, SelectProjectionItem, TableSource};
use crate::types::{ColumnMeta, LOB_LONG};

#[derive(Debug)]
pub(crate) struct DerivedColumn {
    pub column: ColumnDef,
    pub default: Option<Value>,
}

/// The value MySQL gives a `NOT NULL` column of a computed value as its default.
fn expression_default(column: &ColumnDef) -> Option<Value> {
    if !column.not_null
        || matches!(
            column.col_type,
            ColumnType::Date
                | ColumnType::DateTime
                | ColumnType::Timestamp
                | ColumnType::Json
                | ColumnType::Text
                | ColumnType::Blob
        )
    {
        return None;
    }
    implicit_default(column).ok()
}

/// What `CREATE TABLE ... SELECT` creates and then fills.
pub(crate) struct CtasTable<'a> {
    /// The statement, with a definition for every column of the result.
    pub definition: CreateTableStmt<'a>,
    /// Columns that the query alone describes, by their position in the table.
    pub derived: Vec<(usize, DerivedColumn)>,
    /// A generated column of the definition that the query gives a value.
    computed: Option<String>,
}

impl<'a> CtasTable<'a> {
    /// MySQL puts the columns that only the definition names first, then those of the query.
    pub(crate) fn new(stmt: &CreateTableStmt<'a>, columns: Vec<DerivedColumn>) -> Self {
        let mut definition = stmt.clone();
        let mut explicit: Vec<Option<ColumnDefAst<'a>>> =
            definition.columns.drain(..).map(Some).collect();
        let mut selected = Vec::with_capacity(columns.len());
        let mut derived = Vec::new();
        let mut computed = None;
        for found in columns {
            let named = explicit.iter_mut().find(|c| {
                c.as_ref()
                    .is_some_and(|c| c.name.name.eq_ignore_ascii_case(&found.column.name))
            });
            match named.and_then(Option::take) {
                Some(column) => {
                    if computed.is_none() && column.generated.is_some() {
                        computed = Some(found.column.name);
                    }
                    selected.push((column, None));
                }
                None => {
                    let column = placeholder(&found.column, stmt.table.span());
                    selected.push((column, Some(found)));
                }
            }
        }
        definition.columns = explicit.into_iter().flatten().collect();
        for (column, found) in selected {
            if let Some(found) = found {
                derived.push((definition.columns.len(), found));
            }
            definition.columns.push(column);
        }
        CtasTable {
            definition,
            derived,
            computed,
        }
    }

    /// Replaces the placeholders of the derived columns in the validated table.
    pub(crate) fn finish(&self, schema: &mut TableSchema) -> Result<(), SqlError> {
        if let Some(column) = &self.computed {
            return Err(SqlError::generated_col_value_not_allowed(
                column,
                &schema.name,
                None,
            ));
        }
        for (position, found) in &self.derived {
            let keyed = &schema.columns[*position];
            let mut column = found.column.clone();
            column.primary_key = keyed.primary_key;
            column.not_null |= keyed.primary_key;
            schema.columns[*position] = column;
            schema.column_defaults[*position] = found
                .default
                .clone()
                .filter(|v| !(matches!(v, Value::Null) && schema.columns[*position].not_null));
        }
        Ok(())
    }
}

/// Stands in for a derived column while the keys and constraints are validated.
fn placeholder<'a>(column: &ColumnDef, span: Span) -> ColumnDefAst<'a> {
    ColumnDefAst {
        name: Ident {
            name: column.name.clone().into(),
            quoted: true,
            span,
        },
        col_type: column.col_type,
        temporal_fsp: column.temporal_fsp,
        not_null: column.not_null,
        explicit_null: false,
        primary_key: false,
        unique: false,
        auto_increment: false,
        default_current_timestamp: false,
        default_current_timestamp_fsp: 0,
        default_value: None,
        default_expr: None,
        on_update_now: None,
        comment: String::new(),
        checks: Vec::new(),
        collation: Some(column.collation),
        zerofill: column.zerofill,
        display_width: column.display_width,
        enum_values: column.enum_values.clone(),
        generated: None,
        float_scale: None,
        legacy_collation: None,
        is_utf8mb4: false,
        unsigned_number: false,
        invisible: false,
    }
}

impl Session {
    /// The base tables the query reads, under the names it calls them.
    fn ctas_source_tables(&self, query: &QueryBody<'_>) -> Vec<(String, TableSchema)> {
        let QueryBody::Select(select) = query else {
            return Vec::new();
        };
        select
            .from
            .iter()
            .chain(select.joins.iter().map(|join| &join.table))
            .filter_map(|reference| {
                let TableSource::Named { schema, name } = &reference.source else {
                    return None;
                };
                if schema.is_none()
                    && select
                        .ctes
                        .iter()
                        .any(|cte| cte.name.name.eq_ignore_ascii_case(&name.name))
                {
                    return None;
                }
                let table = QualifiedTable {
                    schema: schema.clone(),
                    table: name.clone(),
                };
                let (_, _, found) = self.lookup_table_schema(&table, false).ok()?;
                let called = reference.alias.as_ref().unwrap_or(name);
                Some((called.name.to_string(), found))
            })
            .collect()
    }

    /// The tables and subqueries that a query reads, for the sizes of what it computes from them.
    fn ctas_sources(&self, query: &QueryBody<'_>) -> Vec<Source> {
        let mut sources: Vec<Source> = self
            .ctas_source_tables(query)
            .into_iter()
            .map(|(called, table)| Source {
                called,
                columns: table
                    .columns
                    .iter()
                    .map(|column| (column.name.clone(), Shape::of_column(column)))
                    .collect(),
            })
            .collect();
        let QueryBody::Select(select) = query else {
            return sources;
        };
        let open = |query: &QueryBody<'_>| self.ctas_sources(query);
        let read = select
            .from
            .iter()
            .chain(select.joins.iter().map(|join| &join.table));
        for reference in read {
            let (called, names, body) = match &reference.source {
                TableSource::Derived(body) => {
                    let Some(alias) = &reference.alias else {
                        continue;
                    };
                    (alias, None, &**body)
                }
                TableSource::Named { schema: None, name } => {
                    let Some(cte) = select.ctes.iter().find(|cte| {
                        !cte.recursive && cte.name.name.eq_ignore_ascii_case(&name.name)
                    }) else {
                        continue;
                    };
                    let called = reference.alias.as_ref().unwrap_or(name);
                    (called, Some(&cte.columns), &*cte.query)
                }
                TableSource::Named { .. } => continue,
            };
            let mut columns = Shapes::of_query(body, &open);
            for (column, name) in columns.iter_mut().zip(names.into_iter().flatten()) {
                column.0 = name.name.to_string();
            }
            sources.push(Source {
                called: called.name.to_string(),
                columns,
            });
        }
        sources
    }

    /// Runs the query with its rows locked, so that it waits for those that others are changing.
    /// The locks are gone before the table is made: that needs the schema lock, for which nobody
    /// may wait with row locks.
    fn query_for_new_table(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        if let CatalogBackend::Shared(sc) = &self.catalog {
            self.active_tx = Some(ActiveTx::concurrent(sc));
        }
        let output = self.read_and_lock(|sess| {
            // The snapshot of the attempt before.
            if let Some(ActiveTxState::Concurrent(tx)) =
                sess.active_tx.as_mut().map(|tx| &mut tx.state)
            {
                tx.read_view = None;
            }
            sess.exec_query_stmt(QueryRef::Body(query), params)
        });
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            match &output {
                Ok(_) => self.commit_active_tx()?,
                Err(_) => self.active_tx = None,
            }
        }
        output
    }

    /// Runs the query and works out the columns that its result gives the new table.
    pub(crate) fn ctas_columns(
        &mut self,
        source: &CreateSource<'_>,
        table_collation: Collation,
        params: &[Value],
    ) -> Result<(Vec<DerivedColumn>, Vec<Vec<Value>>), SqlError> {
        let text_rows = self.text_rows.take();
        let output = self.query_for_new_table(&source.query, params);
        self.text_rows = text_rows;
        let QueryOutput::Rows { columns, rows } = output? else {
            return Err(SqlError::unsupported("CREATE TABLE needs a query", None));
        };
        Ok(self.derive_columns(source, table_collation, columns, rows))
    }

    /// The columns that the result `rows` of the query gives the new table, and `rows`.
    pub(crate) fn derive_columns(
        &self,
        source: &CreateSource<'_>,
        table_collation: Collation,
        columns: Vec<ColumnMeta>,
        rows: Vec<Vec<Value>>,
    ) -> (Vec<DerivedColumn>, Vec<Vec<Value>>) {
        let tables = self.ctas_source_tables(&source.query);
        let open = |query: &QueryBody<'_>| self.ctas_sources(query);
        let mut shapes: Vec<_> = Shapes::of_query(&source.query, &open)
            .into_iter()
            .map(|(_, shape)| shape)
            .collect();
        if shapes.len() != columns.len() {
            shapes = vec![None; columns.len()];
        }
        let mut derived = columns
            .iter()
            .zip(shapes)
            .enumerate()
            .map(|(position, (meta, shape))| {
                derive_column(
                    &source.query,
                    &tables,
                    &columns,
                    position,
                    shape,
                    meta,
                    table_collation,
                )
            })
            .collect::<Vec<_>>();
        for (position, found) in derived.iter_mut().enumerate() {
            fit_values(&mut found.column, rows.iter().map(|row| &row[position]));
        }
        (derived, rows)
    }
}

/// Whether a number fits in a column of this type.
fn holds(col_type: ColumnType, value: &Value) -> bool {
    let number = match (value, col_type) {
        (Value::BigInt(n), _) => i128::from(*n),
        (Value::UInt(n), _) => i128::from(*n),
        (Value::Decimal(d), ColumnType::Decimal { precision, scale }) => {
            return d.rescale(precision, scale).is_ok();
        }
        (Value::Decimal(d), _) => d.to_i128_rounded(),
        _ => return true,
    };
    match col_type {
        ColumnType::Int => i32::try_from(number).is_ok(),
        ColumnType::IntUnsigned => u32::try_from(number).is_ok(),
        ColumnType::Decimal { precision, scale } => DecimalVal::from_i128(number)
            .rescale(precision, scale)
            .is_ok(),
        _ => true,
    }
}

/// The most bytes in a `TEXT` or `BLOB`.
const MAX_PLAIN_LOB: usize = 65_535;

/// Widens a column whose values are longer than it says: the length of what a function gives is only
/// an estimate.
fn fit_values<'v>(column: &mut ColumnDef, values: impl Iterator<Item = &'v Value>) {
    let wider = match column.col_type {
        ColumnType::Int => Some(ColumnType::BigInt),
        ColumnType::IntUnsigned => Some(ColumnType::BigIntUnsigned),
        ColumnType::Decimal { scale, .. } => Some(ColumnType::Decimal {
            precision: crate::decimal::MAX_DECIMAL_PRECISION,
            scale,
        }),
        _ => None,
    };
    if let Some(wider) = wider {
        let mut values = values;
        if !values.all(|value| holds(column.col_type, value)) {
            column.col_type = wider;
        }
        return;
    }
    let bytes = |value: &Value| match value {
        Value::Text(s) => s.len(),
        Value::Bytes(b) => b.len(),
        _ => 0,
    };
    let (limit, most, long) = match column.col_type {
        ColumnType::Varchar(limit) => (limit, 16_383, ColumnType::Text),
        ColumnType::VarBinary(limit) => (limit, 65_532, ColumnType::Blob),
        ColumnType::Text | ColumnType::Blob if column.display_width.is_none() => {
            let mut values = values;
            if values.any(|value| bytes(value) > MAX_PLAIN_LOB) {
                column.display_width = Some(LOB_LONG);
            }
            return;
        }
        _ => return,
    };
    let length = |value: &Value| match value {
        // Only a string of more bytes can have more characters.
        Value::Text(s) if s.len() <= limit as usize => 0,
        Value::Text(s) if long == ColumnType::Text => s.chars().count(),
        value => bytes(value),
    };
    let (longest, most_bytes) = values
        .map(|value| (length(value), bytes(value)))
        .fold((0, 0), |a, b| (a.0.max(b.0), a.1.max(b.1)));
    if longest > most {
        column.col_type = long;
        column.display_width = (most_bytes > MAX_PLAIN_LOB).then_some(LOB_LONG);
    } else if longest > limit as usize {
        column.col_type = match long {
            ColumnType::Text => ColumnType::Varchar(longest as u32),
            _ => ColumnType::VarBinary(longest as u32),
        };
    }
}

/// The name of the table (as the query calls it) and of the column that a result column is
/// copied from.
fn source_name<'q>(
    query: &'q QueryBody<'_>,
    meta: &'q [ColumnMeta],
    position: usize,
) -> Option<(Option<&'q str>, &'q str)> {
    let QueryBody::Select(select) = query else {
        return None;
    };
    let items = &select.projection;
    let wildcards = items
        .iter()
        .filter(|i| matches!(i, SelectProjectionItem::Wildcard { .. }))
        .count();
    let expanded = meta.len() + wildcards - items.len().min(meta.len() + wildcards);
    let mut at = 0;
    for item in items {
        match item {
            SelectProjectionItem::Wildcard { .. } => {
                if wildcards > 1 || position < at + expanded {
                    let column = &meta[position];
                    return Some((Some(column.table.as_str()), column.name.as_str()));
                }
                at += expanded;
            }
            SelectProjectionItem::Expr { expr, .. } => {
                if at == position {
                    let mut expr = expr;
                    // MySQL drops a plus sign when it reads the statement.
                    while let ExprKind::UnaryPos(inner) = &expr.kind {
                        expr = inner;
                    }
                    let ExprKind::Column { table, column, .. } = &expr.kind else {
                        return None;
                    };
                    return Some((
                        table.as_ref().map(|t| t.name.as_ref()),
                        column.name.as_ref(),
                    ));
                }
                at += 1;
            }
        }
    }
    None
}

fn derive_column(
    query: &QueryBody<'_>,
    tables: &[(String, TableSchema)],
    all: &[ColumnMeta],
    position: usize,
    shape: Option<Shape>,
    meta: &ColumnMeta,
    table_collation: Collation,
) -> DerivedColumn {
    let copied = source_name(query, all, position).and_then(|(table, column)| {
        let mut found = tables
            .iter()
            .filter(|(called, _)| table.is_none_or(|t| called.eq_ignore_ascii_case(t)))
            .filter_map(|(_, schema)| {
                let (index, definition) = schema.find_column(column)?;
                Some((definition, schema.stored_default(index)))
            });
        found.next()
    });
    if let Some((definition, default)) = copied {
        let mut column = definition.clone();
        column.name.clone_from(&meta.name);
        // The new table holds the values. Its columns may not even have the names of the expression.
        column.generated = None;
        column.not_null = meta.not_null;
        column.primary_key = false;
        column.auto_increment = false;
        column.set_invisible(false);
        let default = if definition.auto_increment {
            expression_default(&column)
        } else {
            default.cloned()
        };
        return DerivedColumn { column, default };
    }
    // A computed column does not pad its values.
    let mut col_type = match meta.col_type {
        ColumnType::Char(length) => ColumnType::Varchar(length),
        other => other,
    };
    let selected = match query {
        QueryBody::Select(select) => match select.projection.get(position) {
            Some(SelectProjectionItem::Expr { expr, .. }) => Some(&expr.kind),
            _ => None,
        },
        QueryBody::Union(_) => None,
    };
    let mut enum_values = Vec::new();
    let mut collation = Collation::from_wire_id(meta.collation_id);
    if let Some(column) = shape.as_ref().and_then(|s| s.copied_column(meta.col_type)) {
        col_type = column.col_type;
        enum_values.clone_from(&column.enum_values);
        collation = Some(column.collation);
    } else if let Some(shape) = shape
        && let Some(computed) = shape.column_type(col_type, selected)
    {
        col_type = computed;
    }
    if enum_values.is_empty() && matches!(col_type, ColumnType::Enum | ColumnType::Set) {
        // Nothing says which members a computed column has, as that of a `UNION`.
        col_type = ColumnType::Varchar(255);
    }
    let collation = if col_type.is_text_like() {
        collation.unwrap_or(table_collation)
    } else {
        Collation::Binary
    };
    if collation == Collation::Binary {
        // A string function of binary strings: a column of characters could not hold its bytes.
        col_type = match col_type {
            ColumnType::Varchar(len) => ColumnType::VarBinary(len),
            ColumnType::Text => ColumnType::Blob,
            other => other,
        };
    }
    let column = ColumnDef {
        name: meta.name.clone(),
        col_type,
        temporal_fsp: match col_type {
            ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time
                if meta.decimals <= 6 =>
            {
                meta.decimals
            }
            _ => 0,
        },
        not_null: meta.not_null,
        primary_key: false,
        auto_increment: false,
        default_current_timestamp: false,
        default_current_timestamp_fsp: 0,
        collation,
        zerofill: false,
        display_width: None,
        enum_values,
        generated: None,
        extra: meta.source.as_deref().map(|s| Box::new(s.to_extra())),
    };
    let default = expression_default(&column);
    DerivedColumn { column, default }
}
