//! How a table gets its primary key, and which unique key MySQL takes in place of one.
//!
//! A primary key of whole columns orders the table. One with a prefix of a column cannot do that,
//! as it does not hold the whole value: the table is a heap then and the key a unique index.

use super::*;

/// Makes `parts` the primary key of `schema`.
pub(super) fn set_primary_key(
    schema: &mut TableSchema,
    parts: &[PrimaryKeyPart<'_>],
    config: &SessionConfig,
    span: Span,
) -> Result<(), SqlError> {
    if schema.has_primary_key() {
        return Err(SqlError::multiple_primary_keys(Some(span)));
    }
    let written: Vec<IndexKeyPartAst<'_>> = parts
        .iter()
        .map(|part| IndexKeyPartAst::Column {
            ident: part.name.clone(),
            prefix_len: part.prefix_len,
        })
        .collect();
    let (key_parts, columns) = validate_index_key_parts(
        schema,
        None,
        &written,
        IndexKind::BTree,
        config.no_backslash_escapes,
    )?;
    let mut index = IndexDef {
        name: "PRIMARY".to_owned(),
        columns,
        unique: true,
        root_page_id: 0,
        kind: IndexKind::BTree,
        key_parts,
    };
    if index
        .columns
        .iter()
        .any(|&c| schema.columns[c].is_virtual())
    {
        return Err(SqlError::generated_col_unsupported(
            "Defining a virtual generated column as primary key",
            Some(span),
        ));
    }
    let whole = !index.has_prefix_part();
    for &column in &index.columns {
        let column = &mut schema.columns[column];
        column.not_null = true;
        column.primary_key = whole;
    }
    if !whole {
        limit_index(schema, &mut index, config, span)?;
        schema.indexes.insert(0, index);
        return Ok(());
    }
    schema.pk_index = match index.columns.as_slice() {
        [only] => Some(*only),
        _ => None,
    };
    schema.pk_columns = index.columns;
    check_primary_key(schema, span)
}

/// Drops the primary key with the action for its kind, and drops and makes it again without the
/// columns that `actions` drop.
pub(super) fn plan_primary_key<'a>(
    schema: &TableSchema,
    actions: Vec<AlterTableAction<'a>>,
) -> Vec<AlterTableAction<'a>> {
    let is_prefix = schema.prefix_pk().is_some();
    let drop_key = |span: Span| match is_prefix {
        true => AlterTableAction::DropIndex(Ident {
            name: "PRIMARY".into(),
            quoted: true,
            span,
        }),
        false => AlterTableAction::DropPrimaryKey(span),
    };
    let is_primary = |name: &Ident<'_>| name.name.eq_ignore_ascii_case("PRIMARY");
    let mut planned: Vec<AlterTableAction<'a>> = actions
        .into_iter()
        .map(|action| match action {
            AlterTableAction::DropPrimaryKey(span) => drop_key(span),
            AlterTableAction::DropIndex(name) if is_primary(&name) => drop_key(name.span),
            other => other,
        })
        .collect();
    let same = |a: &Ident<'_>, b: &Ident<'_>| a.name.eq_ignore_ascii_case(&b.name);
    let dropped = planned.iter().find_map(|action| match action {
        AlterTableAction::DropColumn(name) => schema
            .find_column(&name.name)
            .filter(|(index, _)| schema.in_primary_key(*index))
            .map(|_| name.span),
        _ => None,
    });
    let goes = planned.iter().any(|action| match action {
        AlterTableAction::DropPrimaryKey(_) => true,
        AlterTableAction::DropIndex(name) => is_primary(name),
        _ => false,
    });
    let Some(span) = dropped.filter(|_| !goes) else {
        return planned;
    };
    let mut extra = schema.index_extra("PRIMARY").cloned().unwrap_or_default();
    let descending = std::mem::take(&mut extra.descending);
    let old: Vec<(usize, Option<u32>)> = match schema.prefix_pk() {
        Some(key) => {
            let part = |part: &IndexKeyPart| match part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len,
                } => Some((*col_idx, *prefix_len)),
                IndexKeyPart::Expr { .. } => None,
            };
            key.key_parts.iter().filter_map(part).collect()
        }
        None => schema.pk_cols().iter().map(|&c| (c, None)).collect(),
    };
    let mut left = Vec::new();
    for (at, (column, prefix_len)) in old.into_iter().enumerate() {
        let name = Ident {
            name: schema.columns[column].name.clone().into(),
            quoted: true,
            span,
        };
        let is_dropped = |action: &AlterTableAction<'_>| matches!(action, AlterTableAction::DropColumn(gone) if same(gone, &name));
        if planned.iter().any(is_dropped) {
            continue;
        }
        let renamed = planned.iter().find_map(|action| match action {
            AlterTableAction::ChangeColumn { old_name, new_col } if same(old_name, &name) => {
                Some(new_col.name.clone())
            }
            AlterTableAction::RenameColumn { old_name, new_name } if same(old_name, &name) => {
                Some(new_name.clone())
            }
            _ => None,
        });
        if at < 64 && descending & (1 << at) != 0 {
            extra.descending |= 1 << left.len();
        }
        left.push(PrimaryKeyPart {
            name: renamed.unwrap_or(name),
            prefix_len,
        });
    }
    planned.push(drop_key(span));
    if !left.is_empty() {
        planned.push(AlterTableAction::AddPrimaryKey {
            columns: left,
            span,
            extra,
        });
    }
    planned
}

/// Whether a key starts with `column`, which a column with `AUTO_INCREMENT` needs.
pub(super) fn starts_key(schema: &TableSchema, column: usize) -> bool {
    schema.pk_cols().first() == Some(&column)
        || schema.indexes.iter().any(|index| {
            matches!(index.key_parts.first(),
                Some(IndexKeyPart::Column { col_idx, .. }) if *col_idx == column)
        })
}

/// The unique key without `NULL` that MySQL orders a table without a primary key by.
fn stand_in(schema: &TableSchema) -> Option<&IndexDef> {
    if schema.has_primary_key() {
        return None;
    }
    let index = schema.indexes_as_listed().into_iter().next()?;
    let columns = index.referenced_col_indices(schema);
    let has_null = columns.iter().any(|&c| !schema.columns[c].not_null);
    (index.unique && !has_null).then_some(index)
}

/// Error 3522 for a table whose stand-in for a primary key is invisible.
pub(super) fn check_invisible_primary(schema: &TableSchema) -> Result<(), SqlError> {
    let hidden = |index: &IndexDef| schema.index_extra(&index.name).is_some_and(|e| e.invisible);
    if stand_in(schema).is_some_and(hidden) {
        return Err(SqlError::invisible_primary_key());
    }
    Ok(())
}

/// Refuses `ALTER INDEX` of an index that the table does not have, or that another action of the
/// statement drops or renames, and hiding its primary key.
pub(super) fn check_index_visibility(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<(), SqlError> {
    for action in actions {
        let AlterTableAction::SetIndexVisibility { name, visible } = action else {
            continue;
        };
        let same = |other: &Ident<'_>| other.name.eq_ignore_ascii_case(&name.name);
        let is_primary = name.name.eq_ignore_ascii_case("PRIMARY") && schema.has_primary_key();
        let is_gone = actions.iter().any(|action| match action {
            AlterTableAction::DropIndex(other)
            | AlterTableAction::RenameIndex { old: other, .. } => same(other),
            AlterTableAction::DropPrimaryKey(_) => is_primary,
            _ => false,
        });
        if is_gone || !is_primary && schema.find_index(&name.name).is_none() {
            return Err(SqlError::no_such_key(&name.name, &schema.name, name.span));
        }
        let stands_in =
            stand_in(schema).is_some_and(|index| index.name.eq_ignore_ascii_case(&name.name));
        if !visible && (is_primary || stands_in) {
            return Err(SqlError::invisible_primary_key());
        }
    }
    Ok(())
}

/// The parts of a new index, its columns and its name. A name that is taken is found before a wrong
/// column, but after an expression that no index can have.
pub(super) fn named_index_parts(
    schema: &TableSchema,
    name: Option<&Ident<'_>>,
    parts: Result<(Vec<IndexKeyPart>, Vec<usize>), SqlError>,
) -> Result<(Vec<IndexKeyPart>, Vec<usize>, String), SqlError> {
    let columns = match &parts {
        Ok((_, columns)) => columns.as_slice(),
        Err(error) if matches!(error.errno, 1054 | 3758 | 3762) => return Err(error.clone()),
        Err(_) => &[],
    };
    let name = new_index_name(schema, name, columns)?;
    parts.map(|(parts, columns)| (parts, columns, name))
}

/// The name of a new index on `columns`: the one that is written, or the next free one after the
/// first column.
fn new_index_name(
    schema: &TableSchema,
    name: Option<&Ident<'_>>,
    columns: &[usize],
) -> Result<String, SqlError> {
    let Some(name) = name else {
        let base = columns
            .first()
            .map_or("functional_index", |&c| schema.columns[c].name.as_str());
        return Ok(allocate_auto_index_name(base, &schema.indexes));
    };
    if name.name.eq_ignore_ascii_case("PRIMARY") {
        return Err(SqlError::wrong_index_name(&name.name, name.span));
    }
    if schema.find_index(&name.name).is_some() {
        return Err(SqlError::duplicate_key_name(&name.name, Some(name.span)));
    }
    Ok(name.name.as_ref().to_owned())
}
