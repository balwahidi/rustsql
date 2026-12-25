//! `USE`, `FORCE` and `IGNORE INDEX` of a table: which keys the planner may not use.

use super::BoundTable;
use super::stored_exprs::{index_prints_times, index_varies};
use crate::ast::{IndexHintKind, IndexHintScope, TableRef};
use crate::catalog::{IndexDef, TableSchema};
use crate::error::{ErrorCategory, SqlError};
use crate::stmt_env;

/// The primary key in [`BoundTable::banned_access`] and [`BoundTable::banned_order`].
pub(super) const PRIMARY: usize = usize::MAX;

pub(super) fn apply(bt: &mut BoundTable, tref: &TableRef<'_>) -> Result<(), SqlError> {
    ban_varying(bt);
    let hints = &tref.index_hints;
    if hints.is_empty() {
        return Ok(());
    }
    let has = |kind| hints.iter().any(|h| h.kind == kind);
    if has(IndexHintKind::Use) && has(IndexHintKind::Force) {
        return Err(SqlError::new(
            ErrorCategory::Syntax,
            1221,
            "HY000",
            "Incorrect usage of USE INDEX and FORCE INDEX",
            Some(tref.span),
        ));
    }
    let mut named = Vec::with_capacity(hints.len());
    for hint in hints {
        let mut positions = Vec::with_capacity(hint.names.len());
        for name in &hint.names {
            let secondary = bt.schema.indexes.iter().position(|index| {
                index.name.eq_ignore_ascii_case(&name.name) && !is_hidden(&bt.schema, index)
            });
            let position = match secondary {
                Some(position) => position,
                None if name.name.eq_ignore_ascii_case("PRIMARY")
                    && !bt.schema.pk_cols().is_empty() =>
                {
                    PRIMARY
                }
                None => {
                    return Err(SqlError::new(
                        ErrorCategory::UnknownColumn,
                        1176,
                        "42000",
                        format!("Key '{}' doesn't exist in table '{}'", name.name, bt.alias),
                        Some(name.span),
                    ));
                }
            };
            positions.push(position);
        }
        named.push((hint.kind, hint.scope, positions));
    }
    for (scope, banned) in [
        (IndexHintScope::Join, &mut bt.banned_access),
        (IndexHintScope::OrderBy, &mut bt.banned_order),
    ] {
        let here = |s: IndexHintScope| s == IndexHintScope::All || s == scope;
        let restricted = named
            .iter()
            .any(|(kind, s, _)| *kind != IndexHintKind::Ignore && here(*s));
        for position in (0..bt.schema.indexes.len()).chain([PRIMARY]) {
            let listed = |ignore: bool| {
                named.iter().any(|(kind, s, positions)| {
                    (*kind == IndexHintKind::Ignore) == ignore
                        && here(*s)
                        && positions.contains(&position)
                })
            };
            if listed(true) || (restricted && !listed(false)) {
                banned.push(position);
            }
        }
    }
    Ok(())
}

/// Whether the index is `INVISIBLE` and the session does not use such ones.
pub(super) fn is_hidden(schema: &TableSchema, index: &IndexDef) -> bool {
    schema
        .index_extra(&index.name)
        .is_some_and(|extra| extra.invisible)
        && !stmt_env::get().invisible_indexes
}

/// Bans the invisible indexes, those that do not hold the values this session computes, and those that do not find all
/// rows.
pub(super) fn ban_varying(bt: &mut BoundTable) {
    if !bt.schema.has_usable_pk() {
        bt.banned_access.push(PRIMARY);
        bt.banned_order.push(PRIMARY);
    }
    for (position, index) in bt.schema.indexes.iter().enumerate() {
        if index_varies(&bt.schema, index)
            || index_prints_times(&bt.schema, index)
            || bt.schema.old_keys().contains(&position)
            || is_hidden(&bt.schema, index)
        {
            bt.banned_access.push(position);
            bt.banned_order.push(position);
        }
    }
}
