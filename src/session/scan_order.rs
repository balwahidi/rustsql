//! The order in which a statement goes through its rows, where MySQL's order can be told: it
//! decides which rows a `LIMIT` takes and whether `SET id = id + 1` runs into a row that is still
//! there.

use super::*;

/// Sorts rows as they are read through an index, or in the order of the table without one. The
/// table is ordered by its primary key, else by its first unique key without `NULL`s, else by the
/// time that rows were added.
///
/// Rows have to come in the order of their canonical keys if there is no index to go by.
pub(super) fn sort_as_read(
    schema: &TableSchema,
    by_index: Option<usize>,
    rows: &mut Vec<KeyedRow>,
) -> Result<(), SqlError> {
    let clustering = schema.clustering_key().filter(|&key| Some(key) != by_index);
    if rows.len() < 2 || (by_index.is_none() && clustering.is_none()) {
        return Ok(());
    }
    let mut placed = Vec::with_capacity(rows.len());
    for (ck, row) in rows.drain(..) {
        let mut place = Vec::new();
        for index in by_index.into_iter().chain(clustering) {
            place.extend(index_prefix(schema, index, &row)?);
        }
        place.extend_from_slice(&ck);
        placed.push((place, (ck, row)));
    }
    placed.sort_by(|a, b| a.0.cmp(&b.0));
    rows.extend(placed.into_iter().map(|(_, row)| row));
    Ok(())
}

/// Compares two rows that are equal in the index that they are read through.
pub(super) fn compare_ties(schema: &TableSchema, a: &KeyedRow, b: &KeyedRow) -> Ordering {
    let by_key = schema.clustering_key().and_then(|index| {
        let a = index_prefix(schema, index, &a.1).ok()?;
        let b = index_prefix(schema, index, &b.1).ok()?;
        Some(a.cmp(&b))
    });
    by_key
        .unwrap_or(Ordering::Equal)
        .then_with(|| a.0.cmp(&b.0))
}

/// Sorts the rows that a statement found by reading the whole table, as if it had used the index
/// that suits its `WHERE` clause.
pub(super) fn sort_found_rows(
    schema: &TableSchema,
    alias: Option<&str>,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    rows: &mut Vec<KeyedRow>,
) -> Result<(), SqlError> {
    if rows.len() < 2 {
        return Ok(());
    }
    let layout = TableLayoutMode::Clustered;
    let ranges =
        where_clause.and_then(|w| plan_dml_row_ranges(w, schema, alias, layout, None, ctx, params));
    sort_as_read(schema, ranges.and_then(|r| r.idx_pos), rows)
}

fn index_prefix(schema: &TableSchema, index: usize, row: &[Value]) -> Result<Vec<u8>, SqlError> {
    encode_index_prefix_for_def(schema, &schema.indexes[index], row)
        .map(|(prefix, _)| prefix)
        .map_err(SqlError::from)
}
