//! The `AUTO_INCREMENT` values of the rows of a statement, and what its OK packet and
//! `LAST_INSERT_ID()` say about them. See [`crate::auto_values`].

use super::*;
use crate::auto_values::{Block, Exhausted};

/// The value of the new row `row_num`, from the blocks of the statement. `reserve` takes a new one
/// from the counter of the table, given where it starts at least, how many values it has and the
/// largest value of the column.
pub(super) fn make_id(
    config: &SessionConfig,
    col: &ColumnDef,
    row_num: usize,
    reserve: impl FnOnce(u128, u64, u64) -> Result<Block, Exhausted>,
) -> Result<u64, SqlError> {
    let last = max_auto_inc_for_col(col);
    let functions = &config.functions;
    let is_strict = config.strict_mode && !functions.ignores_errors();
    let value = functions.auto_values(|auto| {
        auto.take(|cursor, need| match reserve(cursor, need, last) {
            Ok(block) => Ok(block),
            Err(Exhausted::OutOfRange(below)) if !is_strict => Ok(Block {
                first: below,
                before: last,
                counter: last,
            }),
            Err(Exhausted::OutOfRange(_)) => Err(SqlError::out_of_range(&col.name, row_num)),
            Err(Exhausted::NoValue) => Err(SqlError::auto_inc_read_failed(None)),
        })
    })?;
    u64::try_from(value)
        .ok()
        .filter(|&value| value <= last && value != u64::MAX)
        .ok_or_else(|| SqlError::auto_inc_read_failed(None))
}

/// The counter of a table that the session has to itself, as `reserve` of [`make_id`].
pub(super) fn own_counter(
    counter: &Cell<u64>,
) -> impl FnMut(u128, u64, u64) -> Result<Block, Exhausted> {
    move |cursor, need, last| {
        let block = crate::auto_values::reserve(counter.get(), cursor, need, last)?;
        counter.set(block.counter);
        Ok(block)
    }
}

/// The counter of a table after a row that was written has `id` in `col`.
pub(super) fn counter_after(col: &ColumnDef, id: u64) -> u64 {
    crate::auto_values::counter_after_row(id, false, max_auto_inc_for_col(col))
}

/// The shared counter of a table, as `reserve` of [`make_id`]. `floor` is what the catalog has of
/// it.
pub(super) fn shared_counter(
    sc: &SharedCatalog,
    table_id: u32,
    floor: u64,
) -> impl FnMut(u128, u64, u64) -> Result<Block, Exhausted> {
    move |cursor, need, last| sc.reserve_auto_block(table_id, floor, cursor, need, last)
}

/// Makes the shared counter what [`staged_rows_written`] says.
pub(super) fn settle(
    sc: &SharedCatalog,
    table_id: u32,
    (counter, retracted): (Option<u64>, Option<(u64, u64)>),
) {
    if let Some((before, after)) = retracted {
        sc.retract_auto_inc(table_id, before, after);
    }
    if let Some(counter) = counter {
        sc.raise_auto_inc(table_id, counter);
    }
}

/// The `AUTO_INCREMENT` column of `row`, a negative value as its two's complement.
pub(super) fn id_in_row(schema: &TableSchema, row: &[Value]) -> u64 {
    (schema.auto_increment_index())
        .and_then(|column| {
            let value = &row[column];
            (value.as_u64()).or_else(|| value.as_i64().map(|value| value as u64))
        })
        .unwrap_or(0)
}

/// A row is handed to the table, which may still refuse it. `made` is the value made for it.
pub(super) fn row_handed(ctx: EvalCtx<'_>, schema: &TableSchema, row: &[Value], made: Option<u64>) {
    let Some(column) = schema.auto_increment_index() else {
        return;
    };
    let given = row[column].as_u64().filter(|&id| id > 0 && made.is_none());
    ctx.config.functions.auto_values(|auto| {
        if let Some(id) = given {
            auto.given(id, max_auto_inc_for_col(&schema.columns[column]));
        }
        auto.row_done();
    });
}

/// A row was inserted. Returns what the counter of the table has to be at least, if the row
/// brought its value along.
pub(super) fn row_written(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    row: &[Value],
    made: Option<u64>,
) -> Option<u64> {
    let column = schema.auto_increment_index()?;
    let id = id_in_row(schema, row);
    let last = max_auto_inc_for_col(&schema.columns[column]);
    ctx.config.functions.auto_values(|auto| {
        auto.last_value = id;
        auto.has_changed = true;
        if let Some(made) = made {
            auto.first_written.get_or_insert(made);
            return None;
        }
        let given = row[column].as_u64().filter(|&id| id > 0)?;
        Some(crate::auto_values::counter_after_row(
            given,
            auto.has_reserved(),
            last,
        ))
    })
}

/// How many blocks MySQL has reserved when it fails with `failure` at a row before and after which
/// there are `blocks` here: some refusals come before the row would get its value.
pub(super) fn kept_blocks(blocks: (usize, usize), failure: &SqlError) -> usize {
    match failure.errno {
        1048 | 1364 | 1369 | 3819 => blocks.0,
        _ => blocks.1,
    }
}

/// The rows of a statement that inserts all of them or none, of which `failure` is the error of
/// the one after the first `passed`. Returns what the counter of the table has to be at least,
/// and the reservations that MySQL would not have made, as for
/// [`SharedCatalog::retract_auto_inc`].
pub(super) fn staged_rows_written(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    staged: &[StagedInsertEntry],
    passed: usize,
    failure: Option<&SqlError>,
) -> (Option<u64>, Option<(u64, u64)>) {
    if schema.auto_increment_index().is_none() {
        return (None, None);
    }
    let mut counter = None;
    for entry in staged.iter().take(passed) {
        counter = counter.max(row_written(
            ctx,
            schema,
            &entry.row,
            entry.auto_generated_id,
        ));
    }
    let Some(failure) = failure else {
        return (counter, None);
    };
    // MySQL also goes past the value of a duplicate, unless it came with `VALUES`.
    if failure.errno == 1062
        && let Some(entry) = staged.get(passed)
        && entry.auto_generated_id.is_none()
        && let Some(column) = schema.auto_increment_index()
        && let Some(id) = entry.row[column].as_u64().filter(|&id| id > 0)
        && ctx
            .config
            .functions
            .auto_values(|auto| auto.counts_no_rows())
    {
        let last = max_auto_inc_for_col(&schema.columns[column]);
        counter = counter.max(Some(crate::auto_values::counter_after_row(id, true, last)));
    }
    let retracted = staged.get(passed).and_then(|entry| {
        let keep = kept_blocks(entry.blocks, failure);
        ctx.config.functions.auto_values(|auto| auto.retract(keep))
    });
    (counter, retracted)
}

/// A row was handed to the table and not inserted; `mark` is from before it. Returns what the
/// counter of the table has to be at least.
pub(super) fn row_in_the_way(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    row: &[Value],
    made: Option<u64>,
    mark: u128,
) -> Option<u64> {
    let column = schema.auto_increment_index()?;
    let id = id_in_row(schema, row);
    ctx.config.functions.auto_values(|auto| {
        auto.put_back(mark);
        auto.row_done();
        auto.last_value = id;
        // MySQL also goes past the value of a duplicate, unless it came with `VALUES`.
        let given = row[column]
            .as_u64()
            .filter(|&id| id > 0 && made.is_none())?;
        let last = max_auto_inc_for_col(&schema.columns[column]);
        (auto.counts_no_rows())
            .then(|| crate::auto_values::counter_after_row(given, auto.has_reserved(), last))
    })
}

/// Skips a row of `INSERT IGNORE` that has been checked, or fails with its error. `mark` is from
/// before the row. Returns what the counter of the table has to be at least.
pub(super) fn skip_row(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    entry: &StagedInsertEntry,
    mark: u128,
    fault: KeyFault,
    is_ignore: bool,
    warnings: &mut Vec<WarningEntry>,
) -> Result<Option<u64>, SqlError> {
    let made = entry.auto_generated_id;
    let counter = if made.is_some() || matches!(fault, KeyFault::Duplicate { .. }) {
        row_in_the_way(ctx, schema, &entry.row, made, mark)
    } else {
        row_refused(ctx, schema, &entry.row);
        None
    };
    skip_new_row(is_ignore, ctx.config, fault.into(), warnings)?;
    Ok(counter)
}

/// The row that an upsert has updated, `made` being the value made for the new one. Returns what
/// the counter of the table has to be at least.
pub(super) fn row_updated(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    row: &[Value],
    has_changed: bool,
) -> Result<Option<u64>, SqlError> {
    let Some(column) = schema.auto_increment_index() else {
        ctx.config
            .functions
            .auto_values(|auto| auto.has_changed |= has_changed);
        return Ok(None);
    };
    let id = id_in_row(schema, row);
    let last = max_auto_inc_for_col(&schema.columns[column]);
    Ok(ctx.config.functions.auto_values(|auto| {
        auto.last_value = id;
        auto.has_changed |= has_changed;
        let given = row[column].as_u64().filter(|&id| id > 0 && has_changed);
        given.map(|id| crate::auto_values::counter_after_row(id, auto.has_reserved(), last))
    }))
}

/// MySQL refuses an update of an upsert that assigns the `AUTO_INCREMENT` column another one of
/// the values that the statement has reserved, or the one that the new row has: `made` is that one.
pub(super) fn check_update(
    ctx: EvalCtx<'_>,
    schema: &TableSchema,
    assignments: &[Assignment<'_>],
    row: &[Value],
    made: Option<u64>,
) -> Result<(), SqlError> {
    let Some(column) = schema.auto_increment_index() else {
        return Ok(());
    };
    // The OK packet names it even if the row is refused now.
    let id = id_in_row(schema, row);
    (ctx.config.functions).auto_values(|auto| auto.last_value = id);
    let Some(made) = made else {
        return Ok(());
    };
    let name = &schema.columns[column].name;
    let is_assigned = (assignments.iter()).any(|a| a.column.name.eq_ignore_ascii_case(name));
    if is_assigned && !(ctx.config.functions).auto_values(|auto| auto.may_update_to(made, id)) {
        return Err(SqlError::auto_inc_conflict());
    }
    Ok(())
}

/// A row that is refused before it is handed to the table.
pub(super) fn row_refused(ctx: EvalCtx<'_>, schema: &TableSchema, row: &[Value]) {
    let id = id_in_row(schema, row);
    ctx.config
        .functions
        .auto_values(|auto| auto.last_value = id);
}

/// What the `CHECK OPTION` of a view sees of a new row: MySQL checks it before the row gets its
/// value, so the column holds 0.
pub(super) fn before_id<'r>(
    schema: &TableSchema,
    row: &'r [Value],
    is_made: bool,
) -> Cow<'r, [Value]> {
    match schema.auto_increment_index() {
        Some(column) if is_made || matches!(row[column], Value::Null) => {
            let mut row = row.to_vec();
            row[column] = make_zero_int_for_col(schema.columns[column].col_type);
            Cow::Owned(row)
        }
        _ => Cow::Borrowed(row),
    }
}

/// The error of `REPLACE` for a row whose value for the key `index`, or the primary key, was made
/// by the server and exists already. Such a row replaces nothing.
pub(super) fn made_id_exists(
    schema: &TableSchema,
    index: Option<&IndexDef>,
    row: &[Value],
) -> SqlError {
    if schema.auto_increment_index().is_some_and(|column| {
        let col = &schema.columns[column];
        col.col_type == ColumnType::BigIntUnsigned
    }) {
        return SqlError::auto_inc_read_failed(None);
    }
    match index {
        None => SqlError::duplicate_primary_key(&schema.name, &primary_key_text(schema, row)),
        Some(index) => {
            let text = index_key_text(schema, index, row);
            SqlError::duplicate_key(&schema.name, &index.name, &text)
        }
    }
}
