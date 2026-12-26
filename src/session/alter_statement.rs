//! What MySQL finds wrong with the statement of an `ALTER TABLE` before it reads a row, and whether
//! the statement takes away the key that the rows are stored by.

use super::alter_plan::wrong_auto_key;
use super::key_list::some_key_starts_with;
use super::primary_key::stand_in;
use super::*;

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The column of `schema` that no earlier action of the statement has taken.
fn take(schema: &TableSchema, taken: &mut [bool], name: &Ident<'_>) -> Option<usize> {
    let (index, _) = schema.find_column(&name.name)?;
    (!std::mem::replace(&mut taken[index], true)).then_some(index)
}

fn unknown(name: &Ident<'_>, schema: &TableSchema) -> SqlError {
    SqlError::unknown_column(&name.name, &schema.name, Some(name.span))
}

/// A column of the table that the statement leaves.
#[derive(Clone)]
struct Left {
    name: String,
    added: bool,
    auto_increment: bool,
}

/// The columns that `actions` leave of `schema`, in their order. Every `CHANGE`, `MODIFY`, `RENAME`
/// and `ALTER COLUMN` needs a column of its own that no `DROP` takes. Added and moved columns take
/// their places in the order of the statement, among the columns by their new names, and `AFTER`
/// needs another column that is there by then.
fn columns_left(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<Vec<Left>, SqlError> {
    let mut taken = vec![false; schema.columns.len()];
    let mut left: Vec<Option<Left>> = schema
        .columns
        .iter()
        .map(|column| {
            Some(Left {
                name: column.name.clone(),
                added: false,
                auto_increment: column.auto_increment,
            })
        })
        .collect();
    let mut no_drop = None;
    for action in actions {
        if let AlterTableAction::DropColumn(name) = action {
            match take(schema, &mut taken, name) {
                Some(index) => left[index] = None,
                None => no_drop = no_drop.or(Some(name)),
            }
        }
    }
    // The columns that get a place of their own, with the place.
    let mut placed = Vec::new();
    for (at, action) in actions.iter().enumerate() {
        let place = match actions.get(at + 1) {
            Some(AlterTableAction::MoveColumn { after, .. }) => Some(after),
            _ => None,
        };
        let (old, new, auto) = match action {
            AlterTableAction::ModifyColumn(new) => (&new.name, &new.name, Some(new.auto_increment)),
            AlterTableAction::ChangeColumn { old_name, new_col } => {
                (old_name, &new_col.name, Some(new_col.auto_increment))
            }
            AlterTableAction::RenameColumn { old_name, new_name } => (old_name, new_name, None),
            AlterTableAction::AlterColumnDefault { name, .. }
            | AlterTableAction::SetColumnVisibility { name, .. } => (name, name, None),
            AlterTableAction::AddColumn(new) => {
                let column = Left {
                    name: new.name.name.to_string(),
                    added: true,
                    auto_increment: new.auto_increment,
                };
                placed.push((column, place));
                continue;
            }
            _ => continue,
        };
        let index = take(schema, &mut taken, old).ok_or_else(|| unknown(old, schema))?;
        if let Some(column) = &mut left[index]
            && !matches!(action, AlterTableAction::AlterColumnDefault { .. })
            && !matches!(action, AlterTableAction::SetColumnVisibility { .. })
        {
            column.name = new.name.to_string();
            column.auto_increment = auto.unwrap_or(column.auto_increment);
        }
        if place.is_some()
            && let Some(column) = &left[index]
        {
            placed.push((column.clone(), place));
        }
    }
    let mut left: Vec<Left> = left.into_iter().flatten().collect();
    for (column, place) in placed {
        // A column that moves leaves its old place first.
        if place.is_some()
            && let Some(at) = left.iter().position(|c| same(&c.name, &column.name))
            && !column.added
        {
            left.remove(at);
        }
        let at = match place {
            None => left.len(),
            Some(None) => 0,
            Some(Some(after)) => {
                let before = left.iter().position(|c| same(&c.name, &after.name));
                before.ok_or_else(|| unknown(after, schema))? + 1
            }
        };
        left.insert(at, column);
    }
    if let Some(name) = no_drop {
        return Err(SqlError::unknown_index(&name.name, Some(name.span)));
    }
    Ok(left)
}

/// Error 1091 for a key to drop that the table does not have, or that is dropped twice.
fn check_dropped_keys(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<(), SqlError> {
    let mut indexes: Vec<&str> = Vec::new();
    let mut foreign: Vec<&str> = Vec::new();
    for action in actions {
        let (name, span, exists, seen) = match action {
            AlterTableAction::DropPrimaryKey(span) => {
                ("PRIMARY", *span, schema.has_primary_key(), &mut indexes)
            }
            AlterTableAction::DropIndex(name) => {
                let exists = schema.find_index(&name.name).is_some()
                    || same(&name.name, "PRIMARY") && schema.has_primary_key();
                (name.name.as_ref(), name.span, exists, &mut indexes)
            }
            AlterTableAction::DropForeignKey(name) => {
                let exists = schema.find_foreign_key(&name.name).is_some();
                (name.name.as_ref(), name.span, exists, &mut foreign)
            }
            _ => continue,
        };
        if !exists || seen.iter().any(|other| same(other, name)) {
            return Err(SqlError::unknown_index(name, Some(span)));
        }
        seen.push(name);
    }
    Ok(())
}

/// Whether the table has its primary key after the drops of `actions`.
fn keeps_primary_key(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let drops_key = actions.iter().any(|action| match action {
        AlterTableAction::DropPrimaryKey(_) => true,
        AlterTableAction::DropIndex(name) => same(&name.name, "PRIMARY"),
        _ => false,
    });
    let drops = |column: &str| {
        actions.iter().any(
            |action| matches!(action, AlterTableAction::DropColumn(name) if same(&name.name, column)),
        )
    };
    let mut parts = schema.pk_cols().iter();
    let prefix = schema.prefix_pk().is_some();
    // The key goes with the last of its columns.
    !drops_key && (prefix || parts.any(|&at| !drops(&schema.columns[at].name)))
}

/// The keys that `actions` add, in the order in which they are written.
fn check_new_keys(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
    left: &[Left],
) -> Result<(), SqlError> {
    let has_column = |name: &str| left.iter().any(|column| same(&column.name, name));
    let drops_index = |index: &str| {
        actions.iter().any(
            |action| matches!(action, AlterTableAction::DropIndex(name) if same(&name.name, index)),
        )
    };
    let renamed = |index: &str| {
        actions.iter().find_map(|action| match action {
            AlterTableAction::RenameIndex { old, new } if same(&old.name, index) => {
                Some(new.name.to_string())
            }
            _ => None,
        })
    };
    let mut primary = schema.has_primary_key() && keeps_primary_key(schema, actions);
    let mut names: Vec<String> = schema
        .indexes
        .iter()
        .filter(|index| !drops_index(&index.name))
        // An index goes with the last of its columns.
        .filter(|index| {
            index.has_expr_part()
                || index.referenced_col_indices(schema).iter().any(|&at| {
                    let column = &schema.columns[at].name;
                    !actions.iter().any(|action| {
                        matches!(action, AlterTableAction::DropColumn(name) if same(&name.name, column))
                    })
                })
        })
        .map(|index| renamed(&index.name).unwrap_or_else(|| index.name.clone()))
        .collect();
    for action in actions {
        match action {
            AlterTableAction::AddPrimaryKey { columns, .. } => {
                if std::mem::replace(&mut primary, true) {
                    return Err(SqlError::multiple_primary_keys(None));
                }
                for part in columns {
                    if !has_column(&part.name.name) {
                        return Err(SqlError::missing_key_column(
                            &part.name.name,
                            part.name.span,
                        ));
                    }
                }
            }
            AlterTableAction::AddIndex {
                name, key_parts, ..
            } => {
                if let Some(name) = name {
                    if names.iter().any(|other| same(other, &name.name)) {
                        return Err(SqlError::duplicate_key_name(&name.name, Some(name.span)));
                    }
                    names.push(name.name.to_string());
                }
                for part in key_parts {
                    if let IndexKeyPartAst::Column { ident, .. } = part
                        && !has_column(&ident.name)
                    {
                        return Err(SqlError::missing_key_column(&ident.name, ident.span));
                    }
                }
            }
            AlterTableAction::AddColumn(new)
            | AlterTableAction::ModifyColumn(new)
            | AlterTableAction::ChangeColumn { new_col: new, .. }
                if new.primary_key =>
            {
                if std::mem::replace(&mut primary, true) {
                    return Err(SqlError::multiple_primary_keys(Some(new.name.span)));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The errors of the names and keys of the statement, in the order in which MySQL finds them: a
/// column to change that is not there (1054), something to drop that is not there (1091), two
/// columns of one name (1060), the keys to add (1061, 1068, 1072) and an `AUTO_INCREMENT` column
/// that would be without a key or not the only one (1075). Gives the names of the columns that the
/// statement leaves, in their order.
pub(super) fn check_statement(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<Vec<String>, SqlError> {
    let left = columns_left(schema, actions)?;
    check_dropped_keys(schema, actions)?;
    // A table without columns and a type that cannot count have errors of their own.
    let cannot_count = actions.iter().any(|action| match action {
        AlterTableAction::AddColumn(new)
        | AlterTableAction::ModifyColumn(new)
        | AlterTableAction::ChangeColumn { new_col: new, .. } => {
            new.auto_increment && !new.col_type.is_integer()
        }
        _ => false,
    });
    let names = |left: Vec<Left>| left.into_iter().map(|column| column.name).collect();
    if left.is_empty() || cannot_count {
        return Ok(names(left));
    }
    let mut seen = HashSet::with_capacity(left.len());
    for column in &left {
        if !seen.insert(column.name.to_ascii_lowercase()) {
            return Err(SqlError::duplicate_column(&column.name, None));
        }
    }
    let mut auto = left.iter().filter(|column| column.auto_increment);
    let (first, second) = (auto.next(), auto.next());
    // Two of them are found before the keys are looked at, one without a key after.
    if second.is_some() {
        return Err(wrong_auto_key(Span::new(0, 0, 1, 1)));
    }
    check_new_keys(schema, actions, &left)?;
    if first.is_some_and(|column| !some_key_starts_with(schema, actions, &column.name)) {
        return Err(wrong_auto_key(Span::new(0, 0, 1, 1)));
    }
    Ok(names(left))
}

/// The unique key that the rows of a table without a primary key are stored by.
fn goes_with_stand_in(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let Some(key) = stand_in(schema) else {
        return false;
    };
    let columns = key.referenced_col_indices(schema);
    let drops_column = actions.iter().any(|action| {
        matches!(action, AlterTableAction::DropColumn(name)
            if columns.iter().any(|&at| same(&schema.columns[at].name, &name.name)))
    });
    let drops_key = actions.iter().any(
        |action| matches!(action, AlterTableAction::DropIndex(name) if same(&name.name, &key.name)),
    );
    drops_column || drops_key && !is_added_again(schema, actions, key)
}

/// Whether `actions` add the unique key `key` as it is, which keeps it if they also drop it.
fn is_added_again(schema: &TableSchema, actions: &[AlterTableAction<'_>], key: &IndexDef) -> bool {
    let columns = key.referenced_col_indices(schema);
    actions.iter().any(|action| match action {
        AlterTableAction::AddIndex {
            name: Some(name),
            key_parts,
            unique: true,
            ..
        } => {
            same(&name.name, &key.name)
                && key_parts.len() == columns.len()
                && key_parts.iter().zip(&columns).all(|(part, &at)| {
                    matches!(part, IndexKeyPartAst::Column { ident, prefix_len: None }
                        if same(&ident.name, &schema.columns[at].name))
                })
        }
        _ => false,
    })
}

/// Whether `actions` add a unique key that can take the place of the one that goes: its columns are
/// all `NOT NULL` afterwards.
fn adds_stand_in(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let definition = |column: &str| {
        actions.iter().find_map(|action| match action {
            AlterTableAction::AddColumn(new)
            | AlterTableAction::ModifyColumn(new)
            | AlterTableAction::ChangeColumn { new_col: new, .. }
                if same(&new.name.name, column) =>
            {
                Some(new)
            }
            _ => None,
        })
    };
    let not_null = |column: &str| match definition(column) {
        Some(new) => new.not_null || new.primary_key || new.auto_increment,
        None => schema.find_column(column).is_some_and(|(_, c)| c.not_null),
    };
    actions.iter().any(|action| match action {
        AlterTableAction::AddIndex {
            key_parts,
            unique: true,
            ..
        } => key_parts.iter().all(|part| {
            matches!(part, IndexKeyPartAst::Column { ident, prefix_len: None }
                if not_null(&ident.name))
        }),
        AlterTableAction::AddColumn(new)
        | AlterTableAction::ModifyColumn(new)
        | AlterTableAction::ChangeColumn { new_col: new, .. } => new.unique && new.not_null,
        _ => false,
    })
}

/// Whether the statement drops the key that the rows are stored by, without one that MySQL can
/// build in place instead: then it copies the rows. That key is the primary key, or else the first
/// unique key without `NULL`.
pub(super) fn drops_clustered_key(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let primary = schema.has_primary_key();
    let goes = match primary {
        true => !keeps_primary_key(schema, actions),
        false => goes_with_stand_in(schema, actions),
    };
    let adds_primary = actions.iter().any(|action| match action {
        AlterTableAction::AddPrimaryKey { .. } => true,
        AlterTableAction::AddColumn(new)
        | AlterTableAction::ModifyColumn(new)
        | AlterTableAction::ChangeColumn { new_col: new, .. } => new.primary_key,
        _ => false,
    });
    if !goes || adds_primary {
        return false;
    }
    // Another key that could have stood in before the statement is preferred to a new one.
    let other_candidate = schema.indexes.iter().any(|index| {
        let columns = index.referenced_col_indices(schema);
        let dropped = actions.iter().any(|action| {
            matches!(action, AlterTableAction::DropIndex(name) if same(&name.name, &index.name))
        }) && !is_added_again(schema, actions, index);
        // The key that goes, unless it is added again.
        let is_old_key = !primary
            && stand_in(schema).is_some_and(|key| key.name == index.name)
            && goes_with_stand_in(schema, actions);
        index.unique
            && !index.is_primary()
            && !dropped
            && !is_old_key
            && !index.has_expr_part()
            && columns.iter().all(|&at| schema.columns[at].not_null)
    });
    other_candidate || !adds_stand_in(schema, actions)
}
