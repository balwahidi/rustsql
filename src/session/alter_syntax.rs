//! `ALTER TABLE` actions that only reshape a table: `FIRST`/`AFTER`, `ALTER COLUMN ...
//! DEFAULT`, `ADD PRIMARY KEY`, `RENAME INDEX` and those for `CHECK` constraints.

use super::alter_convert;
use super::*;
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
    mut rows: Vec<Vec<Value>>,
    parts: &[PrimaryKeyPart<'_>],
    span: Span,
    copies: bool,
    config: &SessionConfig,
) -> Result<Reshape, SqlError> {
    let mut keyed = schema.clone();
    set_primary_key(&mut keyed, parts, config, span)?;
    for index in 0..keyed.columns.len() {
        if !keyed.in_primary_key(index) {
            continue;
        }
        if matches!(keyed.stored_default(index), Some(Value::Null)) {
            keyed.column_defaults[index] = None;
        }
        let column = &keyed.columns[index];
        for (at, row) in rows.iter_mut().enumerate() {
            if row[index] == Value::Null {
                let strict = config.strict_mode;
                row[index] =
                    alter_convert::convert(&Value::Null, column, column, at + 1, strict, copies)?;
            }
        }
    }
    if let Some(key) = keyed.prefix_pk() {
        validate_unique_backfill_rows(&keyed, key, &rows)?;
        return Ok(Reshape::Rows(keyed, rows));
    }
    let mut seen = HashSet::with_capacity(rows.len());
    for row in &rows {
        let key = crate::storage::encode_raw_pk(&keyed, row).map_err(SqlError::from)?;
        if !seen.insert(key) {
            let shown = primary_key_text(&keyed, row);
            return Err(SqlError::duplicate_key(&keyed.name, "PRIMARY", &shown));
        }
    }
    Ok(Reshape::Rows(keyed, rows))
}

/// Applies `action` to `schema`; `rows` is only called when the rows are needed.
pub(crate) fn reshape(
    schema: &TableSchema,
    action: &AlterTableAction<'_>,
    copies: bool,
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
        AlterTableAction::CheckTable => {
            check_default_exprs(schema, ctx)?;
            for index in &schema.indexes {
                fulltext_keys::check_index(schema, index)?;
            }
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
                return Err(SqlError::no_such_key(&old.name, &schema.name, old.span));
            };
            if new.name.eq_ignore_ascii_case("PRIMARY") {
                return Err(SqlError::wrong_index_name(&new.name, new.span));
            }
            if found(new).is_some_and(|other| other != index) {
                return Err(SqlError::duplicate_key_name(&new.name, Some(new.span)));
            }
            let mut changed = schema.clone();
            if let Some(mut extra) = schema.index_extra(&schema.indexes[index].name).cloned() {
                extra.generated = false;
                changed.set_index_extra(&schema.indexes[index].name, IndexExtra::default());
                changed.set_index_extra(new.name.as_ref(), extra);
            }
            changed.indexes[index].name = new.name.as_ref().to_owned();
            Ok(Reshape::Schema(changed))
        }
        AlterTableAction::SetIndexVisibility { name, visible } => {
            // An index that another action replaced is gone.
            let Some((_, index)) = schema.find_index(&name.name) else {
                return Ok(Reshape::Nothing);
            };
            let mut changed = schema.clone();
            let mut extra = schema.index_extra(&index.name).cloned().unwrap_or_default();
            extra.invisible = !visible;
            changed.set_index_extra(&index.name, extra);
            Ok(Reshape::Schema(changed))
        }
        AlterTableAction::AddPrimaryKey {
            columns,
            span,
            extra,
        } => {
            let mut added = add_primary_key(schema, rows()?, columns, *span, copies, ctx.config)?;
            if let Reshape::Rows(keyed, _) = &mut added {
                keyed.set_index_extra("PRIMARY", extra.clone());
            }
            Ok(added)
        }
        _ => Ok(Reshape::Nothing),
    }
}
