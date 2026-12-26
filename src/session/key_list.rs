//! The index that a foreign key gets, as MySQL makes it: an index of its own unless another key
//! starts with the same columns, which also replaces it when that key is added later.

use super::*;

/// A column of a key as the statement writes it.
#[derive(PartialEq, Eq)]
struct Part {
    column: String,
    prefix_len: Option<u32>,
    descending: bool,
}

struct Key {
    /// Empty for a key that no foreign key can use: a full-text index or one with an expression.
    parts: Vec<Part>,
    generated: bool,
    from: Origin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// The position of an index of the table, of a definition or of an action.
    At(usize),
    ForeignKey(usize),
    /// Always stays.
    Other,
}

fn is_descending(extra: Option<&IndexExtra>, part: usize) -> bool {
    part < 64 && extra.is_some_and(|extra| extra.descending & (1 << part) != 0)
}

fn written_parts(kind: IndexKind, parts: &[IndexKeyPartAst<'_>], extra: &IndexExtra) -> Vec<Part> {
    if kind == IndexKind::Fulltext {
        return Vec::new();
    }
    let part = |(at, part): (usize, &IndexKeyPartAst<'_>)| match part {
        IndexKeyPartAst::Column { ident, prefix_len } => Some(Part {
            column: ident.name.to_ascii_lowercase(),
            prefix_len: *prefix_len,
            descending: is_descending(Some(extra), at),
        }),
        IndexKeyPartAst::Expr { .. } => None,
    };
    let all: Option<Vec<Part>> = parts.iter().enumerate().map(part).collect();
    all.unwrap_or_default()
}

fn primary_parts(columns: &[PrimaryKeyPart<'_>], extra: &IndexExtra) -> Vec<Part> {
    let part = |(at, part): (usize, &PrimaryKeyPart<'_>)| Part {
        column: part.name.name.to_ascii_lowercase(),
        prefix_len: part.prefix_len,
        descending: is_descending(Some(extra), at),
    };
    columns.iter().enumerate().map(part).collect()
}

fn whole_columns<'n>(names: impl IntoIterator<Item = &'n Ident<'n>>) -> Vec<Part> {
    let part = |name: &Ident<'_>| Part {
        column: name.name.to_ascii_lowercase(),
        prefix_len: None,
        descending: false,
    };
    names.into_iter().map(part).collect()
}

/// Whether `other` can do what the generated `key` is there for.
fn covers(other: &Key, key: &Key) -> bool {
    other.parts.len() >= key.parts.len() && other.parts[..key.parts.len()] == key.parts[..]
}

/// Which of `keys`, in the order in which they are written, MySQL leaves out.
fn left_out(keys: &[Key]) -> Vec<bool> {
    let mut out = vec![false; keys.len()];
    for (at, key) in keys.iter().enumerate() {
        for (before, earlier) in keys[..at].iter().enumerate() {
            if out[before] || !(key.generated || earlier.generated) {
                continue;
            }
            // Of two generated keys the shorter one goes, the earlier one if they are the same.
            let is_shorter = key.parts.len() < earlier.parts.len();
            let (goes, stays) = if !earlier.generated || key.generated && is_shorter {
                (at, before)
            } else {
                (before, at)
            };
            if covers(&keys[stays], &keys[goes]) {
                out[goes] = true;
                break;
            }
        }
    }
    out
}

/// The index for the foreign key `key`.
fn index_of<'a>(key: &ForeignKeyAst<'a>) -> TableIndexAst<'a> {
    let column = |name: &Ident<'a>| IndexKeyPartAst::Column {
        ident: name.clone(),
        prefix_len: None,
    };
    TableIndexAst {
        name: key.name.clone().or_else(|| key.index_name.clone()),
        key_parts: key.columns.iter().map(column).collect(),
        unique: false,
        kind: IndexKind::BTree,
        span: key.span,
        extra: IndexExtra {
            generated: true,
            ..IndexExtra::default()
        },
    }
}

/// The secondary indexes of a new table in the order in which the statement writes them.
pub(super) fn indexes_of_new_table<'a>(stmt: &CreateTableStmt<'a>) -> Vec<TableIndexAst<'a>> {
    let mut keys: Vec<(usize, Key, Option<TableIndexAst<'a>>)> = Vec::new();
    for column in &stmt.columns {
        let start = column.name.span.start;
        let parts = || whole_columns([&column.name]);
        if column.primary_key {
            keys.push((start, explicit(parts()), None));
        }
        if column.unique {
            let index = TableIndexAst {
                name: None,
                key_parts: vec![IndexKeyPartAst::Column {
                    ident: column.name.clone(),
                    prefix_len: None,
                }],
                unique: true,
                kind: IndexKind::BTree,
                span: column.name.span,
                extra: IndexExtra::default(),
            };
            keys.push((start, explicit(parts()), Some(index)));
        }
    }
    if let Some(first) = stmt.table_pk.first() {
        let parts = primary_parts(&stmt.table_pk, &stmt.primary_extra);
        keys.push((first.name.span.start, explicit(parts), None));
    }
    for index in &stmt.table_indexes {
        let parts = written_parts(index.kind, &index.key_parts, &index.extra);
        keys.push((index.span.start, explicit(parts), Some(index.clone())));
    }
    for key in &stmt.foreign_keys {
        let generated = Key {
            parts: whole_columns(&key.columns),
            generated: true,
            from: Origin::Other,
        };
        keys.push((key.span.start, generated, Some(index_of(key))));
    }
    keys.sort_by_key(|(start, ..)| *start);
    let (keys, indexes): (Vec<Key>, Vec<_>) =
        keys.into_iter().map(|(_, key, index)| (key, index)).unzip();
    let out = left_out(&keys);
    let kept = indexes.into_iter().zip(out);
    kept.filter_map(|(index, out)| index.filter(|_| !out))
        .collect()
}

fn explicit(parts: Vec<Part>) -> Key {
    Key {
        parts,
        generated: false,
        from: Origin::Other,
    }
}

/// Whether a key that `actions` leave or add starts with `column`, by its name afterwards.
pub(super) fn some_key_starts_with(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
    column: &str,
) -> bool {
    let mut keys = remaining_keys(schema, actions);
    add_written_keys(&mut keys, actions);
    keys.iter()
        .filter_map(|key| key.parts.first())
        .any(|part| part.column.eq_ignore_ascii_case(column))
}

/// The keys that `actions` leave of `schema`, with the new names of their columns.
fn remaining_keys(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> Vec<Key> {
    let is = |name: &Ident<'_>, other: &str| name.name.eq_ignore_ascii_case(other);
    let name_after = |column: usize| {
        let name = &schema.columns[column].name;
        let mut after = Some(name.to_ascii_lowercase());
        for action in actions {
            match action {
                AlterTableAction::DropColumn(gone) if is(gone, name) => after = None,
                AlterTableAction::ChangeColumn { old_name, new_col } if is(old_name, name) => {
                    after = Some(new_col.name.name.to_ascii_lowercase());
                }
                AlterTableAction::RenameColumn { old_name, new_name } if is(old_name, name) => {
                    after = Some(new_name.name.to_ascii_lowercase());
                }
                _ => {}
            }
        }
        after
    };
    let part = |extra: Option<&IndexExtra>, at: usize, column: usize, prefix_len| {
        Some(Part {
            column: name_after(column)?,
            prefix_len,
            descending: is_descending(extra, at),
        })
    };
    let mut keys = Vec::new();
    let goes =
        |action: &AlterTableAction<'_>| matches!(action, AlterTableAction::DropPrimaryKey(_));
    if schema.has_pk() && !actions.iter().any(goes) {
        let extra = schema.index_extra("PRIMARY");
        let columns = schema.pk_cols().iter().enumerate();
        let parts = columns.filter_map(|(at, &column)| part(extra, at, column, None));
        keys.push(explicit(parts.collect()));
    }
    for (position, index) in schema.indexes.iter().enumerate() {
        let is_dropped = |action: &AlterTableAction<'_>| {
            matches!(action, AlterTableAction::DropIndex(name) if is(name, &index.name))
                || goes(action) && index.is_primary()
        };
        if actions.iter().any(is_dropped) {
            continue;
        }
        let extra = schema.index_extra(&index.name);
        let is_renamed = |action: &AlterTableAction<'_>| matches!(action, AlterTableAction::RenameIndex { old, .. } if is(old, &index.name));
        let usable = !index.is_fulltext() && !index.has_expr_part();
        let parts = index.key_parts.iter().enumerate().filter(|_| usable);
        let parts = parts.filter_map(|(at, key_part)| match key_part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len,
            } => part(extra, at, *col_idx, *prefix_len),
            IndexKeyPart::Expr { .. } => None,
        });
        keys.push(Key {
            parts: parts.collect(),
            generated: extra.is_some_and(|extra| extra.generated)
                && !actions.iter().any(is_renamed),
            from: Origin::At(position),
        });
    }
    keys
}

/// Adds the keys that `actions` write, those of foreign keys among them.
fn add_written_keys(keys: &mut Vec<Key>, actions: &[AlterTableAction<'_>]) {
    for (at, action) in actions.iter().enumerate() {
        match action {
            AlterTableAction::AddColumn(new)
            | AlterTableAction::ModifyColumn(new)
            | AlterTableAction::ChangeColumn { new_col: new, .. }
                if new.unique || new.primary_key =>
            {
                keys.push(explicit(whole_columns([&new.name])));
            }
            AlterTableAction::AddPrimaryKey { columns, extra, .. } => {
                keys.push(explicit(primary_parts(columns, extra)));
            }
            AlterTableAction::AddIndex {
                key_parts,
                kind,
                extra,
                ..
            } => keys.push(explicit(written_parts(*kind, key_parts, extra))),
            AlterTableAction::AddForeignKey(key) => keys.push(Key {
                parts: whole_columns(&key.columns),
                generated: true,
                from: Origin::ForeignKey(at),
            }),
            _ => {}
        }
    }
}

/// Adds the index of each new foreign key that needs one to `actions`, and drops the indexes of
/// foreign keys that a new key replaces.
pub(super) fn plan_foreign_key_indexes<'a>(
    schema: &TableSchema,
    actions: &mut Vec<AlterTableAction<'a>>,
) {
    let mut keys = remaining_keys(schema, actions);
    let old = keys.len();
    add_written_keys(&mut keys, actions);
    if keys.len() == old {
        return;
    }
    let out = left_out(&keys);
    let mut needs_index = Vec::new();
    let mut replaced = Vec::new();
    for (key, out) in keys.iter().zip(out) {
        match key.from {
            Origin::ForeignKey(at) if !out => needs_index.push(at),
            Origin::At(position) if out => replaced.push(schema.indexes[position].name.clone()),
            _ => {}
        }
    }
    let mut planned = Vec::with_capacity(actions.len() + needs_index.len() + replaced.len());
    for (at, action) in actions.drain(..).enumerate() {
        if needs_index.contains(&at)
            && let AlterTableAction::AddForeignKey(key) = &action
        {
            let index = index_of(key);
            planned.push(AlterTableAction::AddIndex {
                name: index.name,
                key_parts: index.key_parts,
                unique: false,
                kind: index.kind,
                span: index.span,
                extra: index.extra,
            });
        }
        planned.push(action);
    }
    for name in replaced {
        planned.push(AlterTableAction::DropIndex(Ident {
            name: name.into(),
            quoted: true,
            span: Span::new(0, 0, 1, 1),
        }));
    }
    *actions = planned;
}
