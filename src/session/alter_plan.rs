//! The order in which the actions of one `ALTER TABLE` are applied, and what they may not do.

use super::alter_copy::Work;
use super::alter_numbering::numbering_start;
use super::alter_statement::check_statement;
use super::key_list::plan_foreign_key_indexes;
use super::primary_key::plan_primary_key;
use super::*;
use crate::ast::{AlterOption, CheckConstraintAst};
use crate::stmt_env;

pub(crate) struct AlterPlan<'a> {
    pub actions: Vec<AlterTableAction<'a>>,
    /// MySQL would write the table again, so every row counts as affected.
    pub copies: bool,
}

fn same(a: &Ident<'_>, b: &str) -> bool {
    a.name.eq_ignore_ascii_case(b)
}

/// The new name of a column that `action` renames from `old`.
fn renaming<'s, 'a>(action: &'s AlterTableAction<'a>) -> Option<(&'s Ident<'a>, &'s Ident<'a>)> {
    match action {
        AlterTableAction::ChangeColumn { old_name, new_col } => Some((old_name, &new_col.name)),
        AlterTableAction::RenameColumn { old_name, new_name } => Some((old_name, new_name)),
        _ => None,
    }
}

/// Where in the statement's effect an action belongs.
fn phase(schema: &TableSchema, action: &AlterTableAction<'_>) -> u8 {
    // Giving up `AUTO_INCREMENT` comes right after the keys go: a column that leaves the primary
    // key can then hold `NULL` again.
    let drops_auto = |old: &str, new: &ColumnDefAst<'_>| {
        !new.auto_increment
            && schema
                .find_column(old)
                .is_some_and(|(_, c)| c.auto_increment)
    };
    match action {
        AlterTableAction::DropForeignKey(_) | AlterTableAction::DropCheck { .. } => 0,
        AlterTableAction::DropIndex(_) => 1,
        AlterTableAction::DropPrimaryKey(_) => 2,
        AlterTableAction::ModifyColumn(c) if drops_auto(c.name.name.as_ref(), c) => 3,
        AlterTableAction::ChangeColumn { old_name, new_col }
            if drops_auto(old_name.name.as_ref(), new_col) =>
        {
            3
        }
        AlterTableAction::DropColumn(_) => 4,
        AlterTableAction::ChangeColumn { .. } | AlterTableAction::RenameColumn { .. } => 5,
        AlterTableAction::ModifyColumn(_) => 6,
        AlterTableAction::AddColumn(_) => 7,
        AlterTableAction::NumberRows { .. } => 8,
        AlterTableAction::AlterColumnDefault { .. }
        | AlterTableAction::AlterCheck { .. }
        | AlterTableAction::SetColumnVisibility { .. } => 9,
        AlterTableAction::RenameIndex { .. } | AlterTableAction::SetIndexVisibility { .. } => 10,
        AlterTableAction::AddPrimaryKey { .. } | AlterTableAction::AddIndex { .. } => 11,
        // MySQL checks the rows against a new check before it looks up their parents.
        AlterTableAction::AddCheck(_) => 12,
        AlterTableAction::AddForeignKey(_) => 13,
        AlterTableAction::RenameTable(_) => 14,
        AlterTableAction::CheckTable => 15,
        _ => 13,
    }
}

/// Error 4028 for a table without a visible column.
pub(crate) fn check_visible_column(schema: &TableSchema) -> Result<(), SqlError> {
    if schema.visible_columns().next().is_none() {
        return Err(no_visible_column());
    }
    Ok(())
}

fn no_visible_column() -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        4028,
        "HY000",
        "A table must have at least one visible column.",
        None,
    )
}

/// The same for the table that `actions` leave. The actions report columns that do not exist.
fn check_visible_after(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<(), SqlError> {
    let mut visible: Vec<Option<bool>> = schema
        .columns
        .iter()
        .map(|column| Some(!column.is_invisible()))
        .collect();
    for action in actions {
        let (name, after) = match action {
            AlterTableAction::AddColumn(new) if new.invisible => continue,
            AlterTableAction::AddColumn(_) => return Ok(()),
            AlterTableAction::DropColumn(name) => (name, None),
            AlterTableAction::ModifyColumn(new) => (&new.name, Some(!new.invisible)),
            AlterTableAction::ChangeColumn { old_name, new_col } => {
                (old_name, Some(!new_col.invisible))
            }
            AlterTableAction::SetColumnVisibility { name, visible } => (name, Some(*visible)),
            _ => continue,
        };
        let Some((index, _)) = schema.find_column(name.name.as_ref()) else {
            return Ok(());
        };
        visible[index] = after;
    }
    let adds = |action: &AlterTableAction<'_>| matches!(action, AlterTableAction::AddColumn(_));
    let is_empty = visible.iter().all(Option::is_none) && !actions.iter().any(adds);
    if is_empty || visible.contains(&Some(true)) {
        return Ok(());
    }
    Err(no_visible_column())
}

pub(crate) fn wrong_auto_key(span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        1075,
        "42000",
        "Incorrect table definition; there can be only one auto column and it must be defined as a key",
        Some(span),
    )
}

/// Whether `new` turns on `AUTO_INCREMENT` of the column `old` of `schema`, in a way that can work.
fn starts_counting(schema: &TableSchema, old: &Ident<'_>, new: &ColumnDefAst<'_>) -> bool {
    new.auto_increment
        && new.col_type.is_integer()
        && new.default_value.is_none()
        && !new.default_current_timestamp
        && new.generated.is_none()
        && schema
            .find_column(&old.name)
            .is_some_and(|(_, c)| !c.auto_increment)
}

/// The keys that the definition of a column writes, as actions of their own.
fn column_keys<'a>(column: &ColumnDefAst<'a>, unique: bool) -> Vec<AlterTableAction<'a>> {
    let mut keys = Vec::new();
    if unique {
        keys.push(AlterTableAction::AddIndex {
            name: None,
            key_parts: vec![IndexKeyPartAst::Column {
                ident: column.name.clone(),
                prefix_len: None,
            }],
            unique: true,
            kind: IndexKind::BTree,
            span: column.name.span,
            extra: IndexExtra::default(),
        });
    }
    if column.primary_key {
        keys.push(AlterTableAction::AddPrimaryKey {
            columns: vec![PrimaryKeyPart {
                name: column.name.clone(),
                prefix_len: None,
            }],
            span: column.name.span,
            extra: IndexExtra::default(),
        });
    }
    keys
}

/// `ADD COLUMN ... [PRIMARY KEY] [AUTO_INCREMENT]`, and `MODIFY` or `CHANGE` to `AUTO_INCREMENT`,
/// as the steps that make them up: the rows are numbered before the keys are built.
fn split_columns<'a>(
    schema: &TableSchema,
    actions: &[AlterTableAction<'a>],
    start: u64,
) -> Vec<AlterTableAction<'a>> {
    let mut split = Vec::with_capacity(actions.len());
    let mut last = Vec::new();
    // The keys of a changed column, which follow the clause that moves it.
    let mut keys = Vec::new();
    let number = |column: &ColumnDefAst<'a>, keeps_values| AlterTableAction::NumberRows {
        column: column.name.clone(),
        start,
        keeps_values,
    };
    let unique_key = |column: &mut ColumnDefAst<'a>| {
        let written = ColumnDefAst {
            primary_key: false,
            ..column.clone()
        };
        column.unique = false;
        column_keys(&written, true)
    };
    // Until the rows are numbered, the column takes the values that it has.
    let mut uncounted = |column: &mut ColumnDefAst<'a>| {
        last.push(number(column, true));
        let written = column_keys(column, column.unique);
        column.auto_increment = false;
        column.not_null = false;
        column.unique = false;
        column.primary_key = false;
        written
    };
    for action in actions {
        if !matches!(action, AlterTableAction::MoveColumn { .. }) {
            split.append(&mut keys);
        }
        match action {
            AlterTableAction::AddColumn(column) => {
                let mut plain = column.clone();
                plain.primary_key = false;
                plain.auto_increment = false;
                // The rows are numbered before the key is built.
                plain.unique &= !column.auto_increment;
                split.push(AlterTableAction::AddColumn(plain));
                let unique = column.auto_increment && column.unique;
                if column.auto_increment {
                    split.push(number(column, false));
                }
                split.extend(column_keys(column, unique));
            }
            AlterTableAction::ModifyColumn(column)
                if starts_counting(schema, &column.name, column) =>
            {
                let mut plain = column.clone();
                keys = uncounted(&mut plain);
                split.push(AlterTableAction::ModifyColumn(plain));
            }
            AlterTableAction::ChangeColumn { old_name, new_col }
                if starts_counting(schema, old_name, new_col) =>
            {
                let mut new_col = new_col.clone();
                keys = uncounted(&mut new_col);
                split.push(AlterTableAction::ChangeColumn {
                    old_name: old_name.clone(),
                    new_col,
                });
            }
            AlterTableAction::ModifyColumn(column) if column.unique => {
                let mut plain = column.clone();
                keys = unique_key(&mut plain);
                split.push(AlterTableAction::ModifyColumn(plain));
            }
            AlterTableAction::ChangeColumn { old_name, new_col } if new_col.unique => {
                let mut new_col = new_col.clone();
                keys = unique_key(&mut new_col);
                split.push(AlterTableAction::ChangeColumn {
                    old_name: old_name.clone(),
                    new_col,
                });
            }
            _ => split.push(action.clone()),
        }
    }
    // The option has had its say once the rows are numbered.
    let numbered = |a: &AlterTableAction<'_>| matches!(a, AlterTableAction::NumberRows { .. });
    split.append(&mut keys);
    split.append(&mut last);
    if split.iter().any(numbered) {
        split.retain(|a| !matches!(a, AlterTableAction::Option(AlterOption::AutoIncrement(_))));
    }
    split
}

/// Whether a column can have a `DEFAULT (expr)` after the actions.
fn has_default_exprs(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let is_new = |action: &AlterTableAction<'_>| match action {
        AlterTableAction::AddColumn(new)
        | AlterTableAction::ModifyColumn(new)
        | AlterTableAction::ChangeColumn { new_col: new, .. } => new.default_expr.is_some(),
        AlterTableAction::AlterColumnDefault { default_expr, .. } => default_expr.is_some(),
        _ => false,
    };
    schema.columns.iter().any(|c| c.default_expr().is_some()) || actions.iter().any(is_new)
}

/// Whether the actions can change the collation of a column in a full-text index.
fn changes_searched_table(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> bool {
    let changes = |action: &AlterTableAction<'_>| {
        matches!(
            action,
            AlterTableAction::ModifyColumn(_) | AlterTableAction::ChangeColumn { .. }
        )
    };
    schema.indexes.iter().any(IndexDef::is_fulltext) && actions.iter().any(changes)
}

/// The column that `action` drops or gives another name, as `schema` has it.
fn gone_column<'s>(schema: &'s TableSchema, action: &AlterTableAction<'_>) -> Option<&'s str> {
    let name = match action {
        AlterTableAction::DropColumn(name) => name,
        _ => match renaming(action)? {
            (old, new) if !same(new, old.name.as_ref()) => old,
            _ => return None,
        },
    };
    let (_, column) = schema.find_column(name.name.as_ref())?;
    Some(column.name.as_str())
}

/// The checks of `schema` that read `column` and that no action drops by name.
fn checks_that_read<'s>(
    schema: &'s TableSchema,
    actions: &[AlterTableAction<'_>],
    column: &str,
) -> impl Iterator<Item = &'s CheckConstraintDef> {
    let is_dropped = |check: &CheckConstraintDef| {
        actions.iter().any(|action| {
            matches!(action, AlterTableAction::DropCheck { name, .. } if same(name, &check.name))
        })
    };
    let checks = schema.check_constraints.iter();
    checks.filter(move |check| {
        check_constraint_references_column(&check.expr_sql, column) && !is_dropped(check)
    })
}

/// Whether `check` reads one column at most.
fn reads_one_column(schema: &TableSchema, check: &CheckConstraintDef) -> bool {
    let reads = |c: &&ColumnDef| check_constraint_references_column(&check.expr_sql, &c.name);
    schema.columns.iter().filter(reads).count() <= 1
}

/// Refuses to drop or rename a column that something else reads: a generated column, a functional
/// index, a default or a check. The same statement can take that away first.
pub(crate) fn check_dependencies(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
) -> Result<(), SqlError> {
    let drops_column = |other: &str| {
        actions
            .iter()
            .any(|a| matches!(a, AlterTableAction::DropColumn(name) if same(name, other)))
    };
    let drops_index = |other: &str| {
        actions
            .iter()
            .any(|a| matches!(a, AlterTableAction::DropIndex(name) if same(name, other)))
    };
    let keeps_default = |column: &ColumnDef| {
        !actions.iter().any(|action| match action {
            AlterTableAction::DropColumn(name)
            | AlterTableAction::AlterColumnDefault { name, .. }
            | AlterTableAction::ChangeColumn { old_name: name, .. } => same(name, &column.name),
            AlterTableAction::ModifyColumn(new) => same(&new.name, &column.name),
            _ => false,
        })
    };
    // MySQL looks at the columns in the order of the table.
    let mut gone: Vec<(&AlterTableAction<'_>, &str)> = actions
        .iter()
        .filter_map(|action| Some((action, gone_column(schema, action)?)))
        .collect();
    gone.sort_by_key(|(_, column)| schema.find_column(column).map(|(index, _)| index));
    for &(_, column) in &gone {
        // What reads a virtual column reads what that one reads.
        let mut read = vec![column];
        for other in &schema.columns {
            if let Some(generated) = &other.generated
                && other.name != column
                && read
                    .iter()
                    .any(|name| check_constraint_references_column(&generated.expr_sql, name))
            {
                if !drops_column(&other.name) {
                    return Err(SqlError::generated_col_drop_dep(column, None));
                }
                if generated.storage == GeneratedStorage::Virtual {
                    read.push(&other.name);
                }
            }
        }
        check_not_read_by_default(schema, column, keeps_default)?;
        for index in schema
            .indexes
            .iter()
            .filter(|index| !drops_index(&index.name))
        {
            let reads = |part: &IndexKeyPart| {
                matches!(part, IndexKeyPart::Expr { expr_sql, .. }
                    if check_constraint_references_column(expr_sql, column))
            };
            if index.key_parts.iter().any(reads) {
                return Err(SqlError::drop_column_used_by_functional_index(column, None));
            }
        }
    }
    for (action, column) in gone {
        let is_drop = matches!(action, AlterTableAction::DropColumn(_));
        for check in checks_that_read(schema, actions, column) {
            // One that reads nothing else goes with the column.
            if !is_drop || !reads_one_column(schema, check) {
                return Err(SqlError::check_constraint_uses_column(
                    &check.name,
                    column,
                    None,
                ));
            }
        }
    }
    Ok(())
}

/// Gives every constraint that `actions` add a name, in the order in which they are written, makes
/// the checks of column definitions actions of their own and drops those of dropped columns.
fn plan_constraints<'a>(schema: &TableSchema, actions: &mut Vec<AlterTableAction<'a>>) {
    let mut dropped: Vec<String> = Vec::new();
    for column in actions.iter().filter_map(|action| match action {
        AlterTableAction::DropColumn(_) => gone_column(schema, action),
        _ => None,
    }) {
        dropped.extend(checks_that_read(schema, actions, column).map(|check| check.name.clone()));
    }
    let span = Span::new(0, 0, 1, 1);
    let ident = |name: String| Ident {
        name: name.into(),
        quoted: true,
        span,
    };
    for name in dropped {
        actions.push(AlterTableAction::DropCheck {
            name: ident(name),
            is_generic_constraint: false,
        });
    }
    let is_dropped = |constraint: &str| {
        actions.iter().any(|action| {
            matches!(action, AlterTableAction::DropCheck { name, .. } if same(name, constraint))
        })
    };
    let prefix = check_prefix(&schema.name);
    let checks = schema.check_constraints.iter().map(|c| c.name.as_str());
    let mut number = next_number(&prefix, checks.filter(|name| !is_dropped(name)));
    let mut name_it = |check: &mut CheckConstraintAst<'a>| {
        if check.name.is_none() {
            check.name = Some(ident(format!("{prefix}{number}")));
            number += 1;
        }
    };
    let key_prefix = format!("{}_ibfk_", schema.name);
    let keys = schema.foreign_keys.iter().map(|key| key.name.as_str());
    // A foreign key that goes still counts, unlike a check.
    let mut key_number = next_number(&key_prefix, keys);
    let mut added = Vec::new();
    for action in actions.iter_mut() {
        match action {
            AlterTableAction::AddCheck(check) => name_it(check),
            // One with an error stays as it is written, for the message.
            AlterTableAction::AddForeignKey(key)
                if key.name.is_none() && check_foreign_key_columns(key).is_ok() =>
            {
                key.name = Some(ident(format!("{key_prefix}{key_number}")));
                key_number += 1;
            }
            AlterTableAction::AddColumn(new)
            | AlterTableAction::ModifyColumn(new)
            | AlterTableAction::ChangeColumn { new_col: new, .. } => {
                for mut check in std::mem::take(&mut new.checks) {
                    name_it(&mut check);
                    added.push(AlterTableAction::AddCheck(check));
                }
            }
            _ => {}
        }
    }
    actions.append(&mut added);
}

/// The names of the columns once `actions` have run, before any of the added ones is moved.
fn column_order(schema: &TableSchema, actions: &[AlterTableAction<'_>]) -> Vec<String> {
    let mut order: Vec<String> = schema.columns.iter().map(|c| c.name.clone()).collect();
    let position = |order: &[String], name: &Ident<'_>| order.iter().position(|c| same(name, c));
    for action in actions {
        if let AlterTableAction::DropColumn(name) = action {
            order.retain(|column| !same(name, column));
        }
    }
    // Two columns can trade names.
    let mut renamed: Vec<(usize, String)> = Vec::new();
    for (old, new) in actions.iter().filter_map(renaming) {
        if let Some(at) = position(&order, old) {
            renamed.push((at, new.name.to_string()));
        }
    }
    for (at, name) in renamed {
        order[at] = name;
    }
    for action in actions {
        match action {
            AlterTableAction::AddColumn(new) => order.push(new.name.name.to_string()),
            AlterTableAction::MoveColumn { name, after } => {
                let Some(from) = position(&order, name) else {
                    continue;
                };
                let moved = order.remove(from);
                let to = after
                    .as_ref()
                    .map_or(Some(0), |after| position(&order, after).map(|at| at + 1));
                order.insert(to.unwrap_or(from), moved);
            }
            _ => {}
        }
    }
    order
}

/// Adds a column that is computed from other added ones after those, as each is filled when it is
/// added. The result moves the added columns to their places afterwards; it is empty if the order
/// can stay as it is.
fn order_added_columns<'a>(
    schema: &TableSchema,
    actions: &mut Vec<AlterTableAction<'a>>,
) -> Vec<AlterTableAction<'a>> {
    let reads = |new: &ColumnDefAst<'_>, other: &ColumnDefAst<'_>| {
        let exprs = new
            .default_expr
            .iter()
            .map(|default| &default.expr)
            .chain(new.generated.iter().map(|generated| &generated.expr));
        let name = other.name.name.as_ref();
        !same(&new.name, name) && exprs.into_iter().any(|e| expr_references_column(e, name))
    };
    let mut added: Vec<ColumnDefAst<'a>> = actions
        .iter()
        .filter_map(|action| match action {
            AlterTableAction::AddColumn(new) => Some(new.clone()),
            _ => None,
        })
        .collect();
    let is_early = |added: &[ColumnDefAst<'a>], at: usize| {
        added[at + 1..].iter().any(|later| reads(&added[at], later))
    };
    if !(0..added.len()).any(|at| is_early(&added, at)) {
        return Vec::new();
    }
    let order = column_order(schema, actions);
    let is_added = |name: &str| added.iter().any(|new| same(&new.name, name));
    let ident = |name: &str| Ident {
        name: name.to_owned().into(),
        quoted: true,
        span: added[0].name.span,
    };
    let mut moves = Vec::new();
    for (at, name) in order.iter().enumerate() {
        if is_added(name) {
            moves.push(AlterTableAction::MoveColumn {
                name: ident(name),
                after: at.checked_sub(1).map(|before| ident(&order[before])),
            });
        }
    }
    actions.retain(|action| {
        !matches!(action, AlterTableAction::MoveColumn { name, .. } if is_added(&name.name))
    });
    let mut sorted = Vec::with_capacity(added.len());
    while !added.is_empty() {
        // Columns that read each other are refused when they are added.
        let next = (0..added.len()).find(|&at| {
            let others = added.iter().enumerate().filter(|(other, _)| *other != at);
            !others
                .into_iter()
                .any(|(_, other)| reads(&added[at], other))
        });
        sorted.push(added.remove(next.unwrap_or(0)));
    }
    let mut sorted = sorted.into_iter();
    for action in actions {
        if let AlterTableAction::AddColumn(new) = action
            && let Some(next) = sorted.next()
        {
            *new = next;
        }
    }
    moves
}

/// Whether a column that was there before moves. It takes its place among the added ones in the
/// order of the statement, so all of them are placed once they are there.
fn moves_changed_column(actions: &[AlterTableAction<'_>]) -> bool {
    actions.windows(2).any(|pair| {
        matches!(
            pair,
            [
                AlterTableAction::ModifyColumn(_) | AlterTableAction::ChangeColumn { .. },
                AlterTableAction::MoveColumn { .. },
            ]
        )
    })
}

/// The moves that put the columns in `order`.
fn moves_into<'a>(order: &[String]) -> Vec<AlterTableAction<'a>> {
    let ident = |name: &String| Ident {
        name: name.clone().into(),
        quoted: true,
        span: Span::new(0, 0, 1, 1),
    };
    let previous = std::iter::once(None).chain(order.iter().map(Some));
    order
        .iter()
        .zip(previous)
        .map(|(name, after)| AlterTableAction::MoveColumn {
            name: ident(name),
            after: after.map(ident),
        })
        .collect()
}

/// Puts the dropped columns in an order in which none is gone while a generated one still reads it.
fn drop_readers_first(schema: &TableSchema, actions: &mut [AlterTableAction<'_>]) {
    let mut dropped: Vec<&mut AlterTableAction<'_>> = actions
        .iter_mut()
        .filter(|action| matches!(action, AlterTableAction::DropColumn(_)))
        .collect();
    let mut sorted: Vec<AlterTableAction<'_>> = dropped.iter().map(|a| (**a).clone()).collect();
    // A generated column only reads generated ones that come before it.
    sorted.sort_by_cached_key(|action| {
        let name = gone_column(schema, action)?;
        let (index, column) = schema.find_column(name)?;
        Some((!column.is_generated(), std::cmp::Reverse(index)))
    });
    for (slot, action) in dropped.iter_mut().zip(sorted) {
        **slot = action;
    }
}

/// MySQL reads every `DROP`, `CHANGE` and `RENAME` against the table as it was, then adds.
pub(crate) fn plan_alter<'a>(
    schema: &TableSchema,
    actions: &[AlterTableAction<'a>],
    counter: u64,
    config: &SessionConfig,
) -> Result<AlterPlan<'a>, SqlError> {
    let resolved = actions
        .iter()
        .map(|action| resolve_constraint(schema, action))
        .collect::<Result<Vec<_>, _>>()?;
    let order = check_statement(schema, &resolved)?;
    let resolved = plan_primary_key(schema, resolved);
    let actions = resolved.as_slice();
    let copies = Work::of(schema, actions, config)?.check(actions)?;
    check_visible_after(schema, actions)?;
    check_dependencies(schema, actions)?;
    check_index_visibility(schema, actions)?;
    let start = numbering_start(schema, actions, counter);
    let mut actions = split_columns(schema, actions, start);
    plan_foreign_key_indexes(schema, &mut actions);
    plan_constraints(schema, &mut actions);
    drop_readers_first(schema, &mut actions);
    let mut moves = order_added_columns(schema, &mut actions);
    if moves_changed_column(&actions) {
        actions.retain(|action| !matches!(action, AlterTableAction::MoveColumn { .. }));
        moves = moves_into(&order);
    }
    if has_default_exprs(schema, &actions) || changes_searched_table(schema, &actions) {
        actions.push(AlterTableAction::CheckTable);
    }

    // Two columns that trade names go through a temporary one.
    let olds: Vec<String> = actions
        .iter()
        .filter_map(renaming)
        .filter(|(old, new)| !same(new, old.name.as_ref()))
        .map(|(old, _)| old.name.to_ascii_lowercase())
        .collect();
    let mut last = Vec::new();
    let mut temporary = Vec::new();
    for action in &mut actions {
        let Some((old, new)) = renaming(action) else {
            continue;
        };
        if same(new, old.name.as_ref()) || !olds.contains(&new.name.to_ascii_lowercase()) {
            continue;
        }
        let target = new.clone();
        let held = Ident {
            name: format!("#rename{}", last.len()).into(),
            quoted: true,
            span: target.span,
        };
        match action {
            AlterTableAction::ChangeColumn { new_col, .. } => new_col.name = held.clone(),
            AlterTableAction::RenameColumn { new_name, .. } => *new_name = held.clone(),
            _ => {}
        }
        temporary.push((target.name.to_ascii_lowercase(), held.clone()));
        last.push(AlterTableAction::RenameColumn {
            old_name: held,
            new_name: target,
        });
    }
    for action in &mut actions {
        if let AlterTableAction::MoveColumn { name, after } = action {
            for moved in std::iter::once(name).chain(after.as_mut()) {
                if let Some((_, held)) = temporary.iter().find(|(n, _)| same(moved, n)) {
                    *moved = held.clone();
                }
            }
        }
    }

    // A position clause stays behind the action whose column it moves.
    let mut groups: Vec<(u8, Vec<AlterTableAction<'a>>)> = Vec::with_capacity(actions.len());
    for action in actions {
        match (&action, groups.last_mut()) {
            (AlterTableAction::MoveColumn { .. }, Some((_, group))) => group.push(action),
            _ => groups.push((phase(schema, &action), vec![action])),
        }
    }
    if !last.is_empty() {
        groups.push((5, last));
    }
    if !moves.is_empty() {
        groups.push((8, moves));
    }
    groups.sort_by_key(|(phase, _)| *phase);
    Ok(AlterPlan {
        actions: groups.into_iter().flat_map(|(_, group)| group).collect(),
        copies,
    })
}

/// Whether MySQL would write the table again for `action` alone.
pub(crate) fn copies_rows(
    schema: &TableSchema,
    action: &AlterTableAction<'_>,
    config: &SessionConfig,
) -> bool {
    let actions = std::slice::from_ref(action);
    let work = Work::of(schema, actions, config);
    work.and_then(|work| work.check(actions)).unwrap_or(true)
}

/// What `ADD COLUMN ... NOT NULL` without a default gives the rows that are there already.
pub(crate) fn implicit_default(column: &ColumnDef) -> Result<Value, SqlError> {
    Ok(match column.col_type {
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
            // MySQL stores the zero date, which does not exist here.
            return Err(SqlError::new(
                ErrorCategory::Constraint,
                1292,
                "22007",
                format!(
                    "Incorrect date value: '0000-00-00' for column '{}' at row 1; zero dates are not supported, so give the column a DEFAULT",
                    column.name
                ),
                None,
            ));
        }
        ColumnType::Enum => Value::Enum {
            idx: 1,
            label: column.enum_values.first().map_or("", String::as_str).into(),
        },
        ColumnType::Set => Value::Set {
            bits: 0,
            label: "".into(),
        },
        ColumnType::Json => Value::Json("null".into()),
        ColumnType::Time => Value::Time(0),
        ColumnType::Year => Value::Year(0),
        ColumnType::Bit(width) => Value::Bit { value: 0, width },
        _ if column.col_type.is_text_like() => Value::Text(String::new()),
        ColumnType::Binary(n) => Value::Bytes(vec![0; n as usize].into_boxed_slice()),
        ColumnType::VarBinary(_) | ColumnType::Blob => Value::Bytes(Box::default()),
        _ => coerce_for_column(sql_value_to_eval_value(Value::BigInt(0)), column, 1, true)?,
    })
}

/// Runs `change` on a stored row as the session sees it, and gives the row back as it is stored.
/// `ALTER TABLE` works on stored rows, with `TIMESTAMP` in UTC, but expressions and conversions to
/// other types read it in the time zone of the session.
pub(crate) fn in_session_zone(
    ctx: EvalCtx<'_>,
    before: &TableSchema,
    after: &TableSchema,
    row: Vec<Value>,
    change: impl FnOnce(&mut Vec<Value>) -> Result<(), SqlError>,
) -> Result<Vec<Value>, SqlError> {
    let stored = stmt_env::get();
    let session = stmt_env::StmtEnv {
        tz_offset_us: ctx.config.tz_offset_us(),
        ..stored
    };
    let zoned = |schema: &TableSchema| stmt_env::has_timestamp(&schema.columns);
    if session.tz_offset_us == stored.tz_offset_us || !(zoned(before) || zoned(after)) {
        let mut row = row;
        change(&mut row)?;
        return Ok(row);
    }
    let guard = stmt_env::enter(session);
    let mut row = RowSettings::of(stored).convert(before, &row)?;
    change(&mut row)?;
    drop(guard);
    Ok(RowSettings::of(session).convert(after, &row)?)
}

/// The value that the rows of a table get for an added column, as it is stored.
pub(crate) fn stored_backfill(ctx: EvalCtx<'_>, column: &ColumnDef, value: Value) -> Value {
    match value {
        Value::DateTime(us) if column.col_type == ColumnType::Timestamp => {
            Value::DateTime(us.saturating_sub(ctx.config.tz_offset_us()))
        }
        other => other,
    }
}
