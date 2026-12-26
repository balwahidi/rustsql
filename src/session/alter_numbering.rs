//! The values that `ALTER TABLE` gives a column that becomes `AUTO_INCREMENT`.
//!
//! MySQL numbers the rows while it copies them, in the order they are stored in. An added column is
//! numbered in every row. A column that was there before keeps its values, except `NULL` and,
//! without `NO_AUTO_VALUE_ON_ZERO`, `0`. Each number is above every value written before it.

use super::*;
use crate::ast::AlterOption;
use crate::auto_values::{Exhausted, Statement, counter_after_row, largest, reserve};

/// What a statement gives the numbering to start with.
#[derive(Clone, Copy)]
pub(super) struct Numbering {
    /// The `AUTO_INCREMENT` option of the statement, or else the counter of the table if it has an
    /// `AUTO_INCREMENT` column that stays.
    pub start: u64,
    /// The column was there before.
    pub keeps_values: bool,
}

/// Where the numbering of a statement on `schema`, whose counter is `counter`, starts.
pub(super) fn numbering_start(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
    counter: u64,
) -> u64 {
    let option = actions.iter().rev().find_map(|action| match action {
        AlterTableAction::Option(AlterOption::AutoIncrement(next)) => Some(*next),
        _ => None,
    });
    let is_dropped = |column: &str| {
        actions.iter().any(|action| {
            matches!(action, AlterTableAction::DropColumn(name)
                if name.name.eq_ignore_ascii_case(column))
        })
    };
    let counter_stays = schema
        .columns
        .iter()
        .any(|c| c.auto_increment && !is_dropped(&c.name));
    option
        .unwrap_or(if counter_stays { counter } else { 1 })
        .max(1)
}

/// Whether the statement sets the counter of the table: by its option, or by numbering the rows for
/// a column that becomes `AUTO_INCREMENT`. Nothing that was counted before stays above it then.
pub(super) fn sets_counter(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let counts = |name: &str| {
        schema
            .find_column(name)
            .is_some_and(|(_, column)| column.auto_increment)
    };
    actions.iter().any(|action| match action {
        AlterTableAction::Option(AlterOption::AutoIncrement(_)) => true,
        AlterTableAction::AddColumn(new) => new.auto_increment,
        AlterTableAction::ModifyColumn(new) => new.auto_increment && !counts(&new.name.name),
        AlterTableAction::ChangeColumn { old_name, new_col } => {
            new_col.auto_increment && !counts(&old_name.name)
        }
        _ => false,
    })
}

/// Turns on `AUTO_INCREMENT` of the column and numbers the rows. Gives the next counter too.
pub(super) fn number_rows(
    schema: &TableSchema,
    name: &Ident<'_>,
    numbering: Numbering,
    mut rows: Vec<Vec<Value>>,
    no_auto_value_on_zero: bool,
) -> Result<(TableSchema, Vec<Vec<Value>>, u64), SqlError> {
    let (index, _) = schema
        .find_column(name.name.as_ref())
        .ok_or_else(|| SqlError::unknown_column(name.name.as_ref(), &schema.name, None))?;
    let mut changed = schema.clone();
    changed.columns[index].auto_increment = true;
    changed.columns[index].not_null = true;
    if let Some(default) = changed.column_defaults.get_mut(index) {
        *default = None;
    }
    crate::exec::check_not_read_auto_increment(&changed)?;
    let column = changed.columns[index].clone();
    let last = largest(column.col_type);
    // MySQL takes the numbers as for one statement that inserts the rows.
    let mut statement = Statement::begin(rows.len() as u64);
    let mut next = numbering.start;
    for (at, row) in rows.iter_mut().enumerate() {
        let value = &row[index];
        let makes = !numbering.keeps_values
            || *value == Value::Null
            || !no_auto_value_on_zero && value.as_u64() == Some(0);
        if makes {
            let number = statement.take(|cursor, need| {
                let block = reserve(next, cursor, need, last)?;
                next = block.counter;
                Ok::<_, Exhausted>(block)
            });
            // A column that has run out gets its last value again.
            let number = number.map_or(last, |n| u64::try_from(n).map_or(last, |n| n.min(last)));
            row[index] = coerce_for_column(
                sql_value_to_eval_value(Value::UInt(number)),
                &column,
                at + 1,
                true,
            )?;
        } else if let Some(given) = row[index].as_u64().filter(|&id| id > 0) {
            statement.given(given, last);
            next = next.max(counter_after_row(given, statement.has_reserved(), last));
        }
        statement.row_done();
    }
    // A column that was there can now repeat a value in a key.
    if numbering.keeps_values {
        check_unique_rows(&changed, index, &rows)?;
    }
    Ok((changed, rows, next))
}

/// Error 1062 for two rows with one value of a key of the column `index`.
fn check_unique_rows(
    schema: &TableSchema,
    index: usize,
    rows: &[Vec<Value>],
) -> Result<(), SqlError> {
    if schema.in_primary_key(index) && schema.has_pk() {
        let mut seen = HashSet::with_capacity(rows.len());
        for row in rows {
            let key = crate::storage::encode_raw_pk(schema, row).map_err(SqlError::from)?;
            if !seen.insert(key) {
                let shown = primary_key_text(schema, row);
                return Err(SqlError::duplicate_primary_key(&schema.name, &shown));
            }
        }
    }
    for key in &schema.indexes {
        if key.unique && key.referenced_col_indices(schema).contains(&index) {
            validate_unique_backfill_rows(schema, key, rows)?;
        }
    }
    Ok(())
}
