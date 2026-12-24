//! `ALTER TABLE` actions that only reshape a table: `FIRST`/`AFTER`, `ALTER COLUMN ...
//! DEFAULT`, `ADD PRIMARY KEY`, `RENAME INDEX` and those for `CHECK` constraints.

use super::*;
use crate::catalog::IndexExtra;
use crate::exec::check_default_expr;

/// What one of these actions does to a table.
pub(crate) enum Reshape {
    /// Only the catalog entry changes.
    Schema(TableSchema),
    /// Every row has to be written again.
    Rows(TableSchema, Vec<Vec<Value>>),
    Nothing,
}

fn column_index(schema: &TableSchema, name: &Ident<'_>) -> Result<usize, SqlError> {
    schema
        .find_column(name.name.as_ref())
        .map(|(i, _)| i)
        .ok_or_else(|| SqlError::unknown_column(name.name.as_ref(), &schema.name, Some(name.span)))
}

/// Moves column `from` so that it ends up at position `to`.
fn move_column(
    schema: &TableSchema,
    rows: Vec<Vec<Value>>,
    from: usize,
    to: usize,
) -> (TableSchema, Vec<Vec<Value>>) {
    // `order[new position] = old position`
    let mut order: Vec<usize> = (0..schema.columns.len()).filter(|&i| i != from).collect();
    order.insert(to, from);
    let mut new_position = vec![0; order.len()];
    for (new, &old) in order.iter().enumerate() {
        new_position[old] = new;
    }
    let mut moved = schema.clone();
    moved.columns = order.iter().map(|&i| schema.columns[i].clone()).collect();
    moved.column_defaults = order
        .iter()
        .map(|&i| schema.stored_default(i).cloned())
        .collect();
    moved.pk_index = schema.pk_index.map(|i| new_position[i]);
    for column in &mut moved.pk_columns {
        *column = new_position[*column];
    }
    for index in &mut moved.indexes {
        for part in &mut index.key_parts {
            if let IndexKeyPart::Column { col_idx, .. } = part {
                *col_idx = new_position[*col_idx];
            }
        }
        index.sync_columns_from_key_parts();
    }
    for foreign_key in &mut moved.foreign_keys {
        for column in &mut foreign_key.columns {
            *column = new_position[*column];
        }
    }
    let rows = rows
        .into_iter()
        .map(|mut row| {
            order
                .iter()
                .map(|&old| std::mem::replace(&mut row[old], Value::Null))
                .collect()
        })
        .collect();
    (moved, rows)
}

fn add_primary_key(
    schema: &TableSchema,
    rows: Vec<Vec<Value>>,
    names: &[Ident<'_>],
    span: Span,
) -> Result<Reshape, SqlError> {
    if schema.has_pk() {
        return Err(SqlError::multiple_primary_keys(Some(span)));
    }
    let mut keyed = schema.clone();
    let mut columns: Vec<usize> = Vec::with_capacity(names.len());
    for name in names {
        let (index, column) = schema.find_column(name.name.as_ref()).ok_or_else(|| {
            SqlError::new(
                ErrorCategory::Constraint,
                1072,
                "42000",
                format!("Key column '{}' doesn't exist in table", name.name),
                Some(name.span),
            )
        })?;
        if columns.contains(&index) {
            return Err(SqlError::duplicate_column(&column.name, Some(name.span)));
        }
        validate_key_column_type(column, Some(name.span))?;
        columns.push(index);
        keyed.columns[index].primary_key = true;
        keyed.columns[index].not_null = true;
        if matches!(keyed.stored_default(index), Some(Value::Null)) {
            keyed.column_defaults[index] = None;
        }
    }
    keyed.pk_index = match columns.as_slice() {
        [only] => Some(*only),
        _ => None,
    };
    keyed.pk_columns = columns;
    check_primary_key(&keyed, span)?;
    let mut seen = HashSet::with_capacity(rows.len());
    for row in &rows {
        if keyed.pk_columns.iter().any(|&c| row[c] == Value::Null) {
            return Err(SqlError::invalid_use_of_null(
                "Invalid use of NULL value",
                Some(span),
            ));
        }
        let key = crate::storage::encode_raw_pk(&keyed, row).map_err(SqlError::from)?;
        if !seen.insert(key) {
            let shown = keyed
                .pk_columns
                .iter()
                .map(|&c| row[c].to_string())
                .collect::<Vec<_>>()
                .join("-");
            return Err(SqlError::duplicate_key(&keyed.name, "PRIMARY", &shown));
        }
    }
    Ok(Reshape::Rows(keyed, rows))
}

/// Applies `action` to `schema`; `rows` is only called when the rows are needed.
pub(crate) fn reshape(
    schema: &TableSchema,
    action: &AlterTableAction<'_>,
    rows: impl FnOnce() -> Result<Vec<Vec<Value>>, SqlError>,
    ctx: EvalCtx<'_>,
) -> Result<Reshape, SqlError> {
    match action {
        AlterTableAction::MoveColumn { name, after } => {
            let from = column_index(schema, name)?;
            let to = match after {
                None => 0,
                Some(after) => {
                    let after = column_index(schema, after)?;
                    // The column is taken out first, so positions behind it shift down.
                    if after < from { after + 1 } else { after }
                }
            };
            if from == to {
                return Ok(Reshape::Nothing);
            }
            let (moved, rows) = move_column(schema, rows()?, from, to);
            Ok(Reshape::Rows(moved, rows))
        }
        AlterTableAction::AlterColumnDefault {
            name,
            default,
            default_expr,
        } => {
            let index = column_index(schema, name)?;
            let column = &schema.columns[index];
            if column.is_generated() && (default.is_some() || default_expr.is_some()) {
                return Err(SqlError::incorrect_usage(
                    "DEFAULT",
                    "generated column",
                    Some(name.span),
                ));
            }
            if column.auto_increment && (default.is_some() || default_expr.is_some()) {
                return Err(SqlError::invalid_default(&column.name, Some(name.span)));
            }
            if let Some(default) = default_expr {
                check_default_expr(&default.expr, &column.name)?;
            }
            let value = match default {
                Some(expr) => Some(evaluate_column_default(expr, column, ctx)?),
                None => None,
            };
            let mut changed = schema.clone();
            let column = &mut changed.columns[index];
            let value = stored_default(column, value, ctx);
            column.set_no_default(default.is_none() && default_expr.is_none() && !column.not_null);
            changed.column_defaults.resize(changed.columns.len(), None);
            changed.column_defaults[index] = value;
            changed.columns[index].default_current_timestamp = false;
            changed.columns[index].default_current_timestamp_fsp = 0;
            let expr = default_expr.as_ref().map(|default| {
                canonicalize_check_constraint_sql(&default.sql, ctx.config.no_backslash_escapes)
            });
            changed.columns[index].set_default_expr(expr);
            Ok(Reshape::Schema(changed))
        }
        AlterTableAction::CheckDefaults => {
            check_default_exprs(schema, ctx)?;
            Ok(Reshape::Nothing)
        }
        AlterTableAction::AddCheck(_)
        | AlterTableAction::DropCheck { .. }
        | AlterTableAction::AlterCheck { .. } => {
            let changed = change_check(schema, action, rows, ctx)?;
            Ok(changed.map_or(Reshape::Nothing, Reshape::Schema))
        }
        AlterTableAction::SetColumnVisibility { name, visible } => {
            let index = column_index(schema, name)?;
            let mut changed = schema.clone();
            changed.columns[index].set_invisible(!visible);
            Ok(Reshape::Schema(changed))
        }
        AlterTableAction::RenameIndex { old, new } => {
            let found = |name: &Ident<'_>| {
                schema
                    .indexes
                    .iter()
                    .position(|i| i.name.eq_ignore_ascii_case(name.name.as_ref()))
            };
            let Some(index) = found(old) else {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1176,
                    "42000",
                    format!(
                        "Key '{}' doesn't exist in table '{}'",
                        old.name, schema.name
                    ),
                    Some(old.span),
                ));
            };
            if found(new).is_some_and(|other| other != index)
                || new.name.eq_ignore_ascii_case("PRIMARY")
            {
                return Err(SqlError::duplicate_key_name(&new.name, Some(new.span)));
            }
            let mut changed = schema.clone();
            if let Some(extra) = schema.index_extra(&schema.indexes[index].name).cloned() {
                changed.set_index_extra(&schema.indexes[index].name, IndexExtra::default());
                changed.set_index_extra(new.name.as_ref(), extra);
            }
            changed.indexes[index].name = new.name.as_ref().to_owned();
            Ok(Reshape::Schema(changed))
        }
        AlterTableAction::AddPrimaryKey {
            columns,
            span,
            extra,
        } => {
            let mut added = add_primary_key(schema, rows()?, columns, *span)?;
            if let Reshape::Rows(keyed, _) = &mut added {
                keyed.set_index_extra("PRIMARY", extra.clone());
            }
            Ok(added)
        }
        _ => Ok(Reshape::Nothing),
    }
}
