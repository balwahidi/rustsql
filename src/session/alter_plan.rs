//! The order in which the actions of one `ALTER TABLE` are applied, what MySQL would copy for
//! them, and `ALGORITHM` / `LOCK`.

use super::*;
use crate::ast::{AlterAlgorithm, AlterLock, AlterOption, CheckConstraintAst};
use crate::stmt_env;

pub(crate) struct AlterPlan<'a> {
    pub actions: Vec<AlterTableAction<'a>>,
    /// MySQL would write the table again, so every row counts as affected.
    pub copies: bool,
}

/// Why MySQL would copy the table.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyReason {
    No,
    ColumnType,
    /// Only a copy can compute a `DEFAULT (expr)` for the rows.
    AddedDefault,
    AddedCheck,
    Other,
}

fn same(a: &Ident<'_>, b: &str) -> bool {
    a.name.eq_ignore_ascii_case(b)
}

/// Whether changing `old` into `new` leaves the stored values as they are.
fn changes_in_place(old: &ColumnDef, new: &ColumnDefAst<'_>) -> bool {
    if new.collation.is_some_and(|c| c != old.collation) {
        return false;
    }
    // Fewer fraction digits round the times.
    if new.temporal_fsp < old.temporal_fsp {
        return false;
    }
    match (old.col_type, new.col_type) {
        // Longer strings keep their length prefix below 256 bytes, or already have two bytes.
        (ColumnType::Varchar(a), ColumnType::Varchar(b)) => {
            b >= a && ((b * 4 <= 255) || (a * 4 > 255))
        }
        (ColumnType::Enum, ColumnType::Enum) | (ColumnType::Set, ColumnType::Set) => {
            new.enum_values.starts_with(&old.enum_values)
        }
        (a, b) => a == b,
    }
}

/// Why `MODIFY` or `CHANGE` copies the table, if it does.
fn changed_column(old: &ColumnDef, new: &ColumnDefAst<'_>) -> Option<CopyReason> {
    if !changes_in_place(old, new) {
        return Some(CopyReason::ColumnType);
    }
    has_enforced(new).then_some(CopyReason::AddedCheck)
}

fn copy_reason(
    schema: &TableSchema,
    actions: &[AlterTableAction<'_>],
    foreign_key_checks: bool,
) -> CopyReason {
    let adds_primary_key = actions.iter().any(|a| {
        matches!(a, AlterTableAction::AddPrimaryKey { .. })
            || matches!(a, AlterTableAction::AddColumn(c) if c.primary_key)
    });
    let mut reason = CopyReason::No;
    for action in actions {
        let found = match action {
            AlterTableAction::ModifyColumn(new) => schema
                .find_column(new.name.name.as_ref())
                .and_then(|(_, old)| changed_column(old, new)),
            AlterTableAction::ChangeColumn { old_name, new_col } => schema
                .find_column(old_name.name.as_ref())
                .and_then(|(_, old)| changed_column(old, new_col)),
            AlterTableAction::DropPrimaryKey(_) if !adds_primary_key => Some(CopyReason::Other),
            AlterTableAction::AddColumn(new) if new.default_expr.is_some() => {
                Some(CopyReason::AddedDefault)
            }
            AlterTableAction::AddColumn(new) if has_enforced(new) => Some(CopyReason::AddedCheck),
            AlterTableAction::AddCheck(check) if check.enforced => Some(CopyReason::AddedCheck),
            AlterTableAction::AlterCheck {
                name,
                enforced: true,
                ..
            } if schema
                .find_check_constraint(&name.name)
                .is_some_and(|(_, check)| !check.enforced) =>
            {
                Some(CopyReason::AddedCheck)
            }
            AlterTableAction::Option(AlterOption::OrderBy(_)) => Some(CopyReason::Other),
            AlterTableAction::Option(AlterOption::Algorithm(AlterAlgorithm::Copy)) => {
                Some(CopyReason::Other)
            }
            AlterTableAction::AddForeignKey(_) if foreign_key_checks => Some(CopyReason::Other),
            AlterTableAction::ConvertToCharset { collation, .. } => schema
                .columns
                .iter()
                .enumerate()
                .any(|(i, c)| {
                    c.col_type.is_text_like()
                        && c.collation != *collation
                        && (schema.pk_cols().contains(&i)
                            || schema.indexes.iter().any(|ix| ix.columns.contains(&i)))
                })
                .then_some(CopyReason::Other),
            _ => None,
        };
        match found {
            Some(CopyReason::ColumnType) => return CopyReason::ColumnType,
            Some(CopyReason::Other)
                if matches!(reason, CopyReason::AddedDefault | CopyReason::AddedCheck) => {}
            Some(other) => reason = other,
            None => {}
        }
    }
    reason
}

/// Refuses an `ALGORITHM` or `LOCK` that MySQL would refuse for `actions`.
pub(crate) fn check_algorithm_and_lock(
    actions: &[AlterTableAction<'_>],
    copy: CopyReason,
) -> Result<(), SqlError> {
    let mut algorithm = AlterAlgorithm::Default;
    let mut lock = AlterLock::Default;
    let mut adds_index = false;
    for action in actions {
        match action {
            AlterTableAction::Option(AlterOption::Algorithm(value)) => algorithm = *value,
            AlterTableAction::Option(AlterOption::Lock(value)) => lock = *value,
            AlterTableAction::AddIndex { .. }
            | AlterTableAction::AddPrimaryKey { .. }
            | AlterTableAction::DropIndex(_)
            | AlterTableAction::DropPrimaryKey(_)
            | AlterTableAction::AddForeignKey(_)
            | AlterTableAction::ConvertToCharset { .. }
            | AlterTableAction::Option(AlterOption::Rebuild) => adds_index = true,
            _ => {}
        }
    }
    let refused = |code: u16, message: String| {
        Err(SqlError::new(
            ErrorCategory::Unsupported,
            code,
            "0A000",
            message,
            None,
        ))
    };
    if algorithm == AlterAlgorithm::Instant && lock != AlterLock::Default {
        return Err(SqlError::new(
            ErrorCategory::Unsupported,
            1221,
            "HY000",
            "Incorrect usage of ALGORITHM=INSTANT and LOCK=NONE/SHARED/EXCLUSIVE",
            None,
        ));
    }
    match (algorithm, copy) {
        (AlterAlgorithm::Instant, CopyReason::ColumnType) => {
            return refused(
                1846,
                "ALGORITHM=INSTANT is not supported. Reason: Need to rebuild the table to change column type. Try ALGORITHM=COPY/INPLACE.".to_owned(),
            );
        }
        (AlterAlgorithm::Instant, CopyReason::AddedCheck) => {
            return refused(
                1845,
                "ALGORITHM=INSTANT is not supported for this operation. Try ALGORITHM=COPY."
                    .to_owned(),
            );
        }
        (AlterAlgorithm::Instant, _) if adds_index || copy != CopyReason::No => {
            return refused(
                1845,
                "ALGORITHM=INSTANT is not supported for this operation. Try ALGORITHM=COPY/INPLACE."
                    .to_owned(),
            );
        }
        (AlterAlgorithm::Inplace, CopyReason::ColumnType) => {
            return refused(
                1846,
                "ALGORITHM=INPLACE is not supported. Reason: Cannot change column type INPLACE. Try ALGORITHM=COPY.".to_owned(),
            );
        }
        (AlterAlgorithm::Inplace, CopyReason::AddedDefault | CopyReason::AddedCheck) => {
            return refused(
                1845,
                "ALGORITHM=INPLACE is not supported for this operation. Try ALGORITHM=COPY."
                    .to_owned(),
            );
        }
        _ => {}
    }
    if lock == AlterLock::None
        && (copy == CopyReason::AddedCheck || algorithm == AlterAlgorithm::Copy)
    {
        return refused(
            1846,
            "LOCK=NONE is not supported. Reason: COPY algorithm requires a lock. Try LOCK=SHARED."
                .to_owned(),
        );
    }
    if lock == AlterLock::None && copy == CopyReason::AddedDefault {
        return refused(
            1845,
            "LOCK=NONE is not supported for this operation. Try LOCK=SHARED.".to_owned(),
        );
    }
    if lock == AlterLock::None && copy == CopyReason::ColumnType {
        return refused(
            1846,
            "LOCK=NONE is not supported. Reason: Cannot change column type INPLACE. Try LOCK=SHARED."
                .to_owned(),
        );
    }
    Ok(())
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
    // Giving up `AUTO_INCREMENT` has to happen before the column loses its key.
    let drops_auto = |old: &str, new: &ColumnDefAst<'_>| {
        !new.auto_increment
            && schema
                .find_column(old)
                .is_some_and(|(_, c)| c.auto_increment)
    };
    match action {
        AlterTableAction::DropForeignKey(_) | AlterTableAction::DropCheck { .. } => 0,
        AlterTableAction::ModifyColumn(c) if drops_auto(c.name.name.as_ref(), c) => 1,
        AlterTableAction::ChangeColumn { old_name, new_col }
            if drops_auto(old_name.name.as_ref(), new_col) =>
        {
            1
        }
        AlterTableAction::DropIndex(_) => 2,
        AlterTableAction::DropPrimaryKey(_) => 3,
        AlterTableAction::DropColumn(_) => 4,
        AlterTableAction::ChangeColumn { .. } | AlterTableAction::RenameColumn { .. } => 5,
        AlterTableAction::ModifyColumn(_) => 6,
        AlterTableAction::AddColumn(_) => 7,
        AlterTableAction::NumberRows(_) => 8,
        AlterTableAction::AlterColumnDefault { .. }
        | AlterTableAction::AlterCheck { .. }
        | AlterTableAction::SetColumnVisibility { .. } => 9,
        AlterTableAction::RenameIndex { .. } => 10,
        AlterTableAction::AddPrimaryKey { .. } | AlterTableAction::AddIndex { .. } => 11,
        AlterTableAction::AddForeignKey(_) | AlterTableAction::AddCheck(_) => 12,
        AlterTableAction::RenameTable(_) => 14,
        AlterTableAction::CheckDefaults => 15,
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

fn wrong_auto_key(span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        1075,
        "42000",
        "Incorrect table definition; there can be only one auto column and it must be defined as a key",
        Some(span),
    )
}

/// `ADD COLUMN ... [PRIMARY KEY] [AUTO_INCREMENT]` as the steps that make it up.
fn split_added_columns<'a>(
    schema: &TableSchema,
    actions: &[AlterTableAction<'a>],
) -> Result<Vec<AlterTableAction<'a>>, SqlError> {
    let mut split = Vec::with_capacity(actions.len());
    let mut has_auto = schema.columns.iter().any(|c| c.auto_increment);
    for action in actions {
        let AlterTableAction::AddColumn(column) = action else {
            split.push(action.clone());
            continue;
        };
        let mut plain = column.clone();
        plain.primary_key = false;
        plain.auto_increment = false;
        let auto = column.auto_increment;
        if auto {
            let name = column.name.name.as_ref();
            let keyed = column.primary_key
                || column.unique
                || actions.iter().any(|a| match a {
                    AlterTableAction::AddPrimaryKey { columns, .. } => {
                        columns.first().is_some_and(|c| same(c, name))
                    }
                    AlterTableAction::AddIndex { key_parts, .. } => {
                        matches!(key_parts.first(), Some(IndexKeyPartAst::Column { ident, .. })
                            if same(ident, name))
                    }
                    _ => false,
                });
            if has_auto || !keyed {
                return Err(wrong_auto_key(column.name.span));
            }
            has_auto = true;
            // The rows are numbered before the key is built.
            plain.unique = false;
        }
        split.push(AlterTableAction::AddColumn(plain));
        if auto {
            split.push(AlterTableAction::NumberRows(column.name.clone()));
            if column.unique {
                split.push(AlterTableAction::AddIndex {
                    name: None,
                    key_parts: vec![IndexKeyPartAst::Column {
                        ident: column.name.clone(),
                        prefix_len: None,
                    }],
                    unique: true,
                    kind: IndexKind::BTree,
                    span: column.name.span,
                    extra: crate::catalog::IndexExtra::default(),
                });
            }
        }
        if column.primary_key {
            split.push(AlterTableAction::AddPrimaryKey {
                columns: vec![column.name.clone()],
                span: column.name.span,
                extra: crate::catalog::IndexExtra::default(),
            });
        }
    }
    Ok(split)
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

/// Whether the definition of a column brings a check that the rows have to satisfy.
fn has_enforced(new: &ColumnDefAst<'_>) -> bool {
    new.checks.iter().any(|check| check.enforced)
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
            AlterTableAction::AddForeignKey(key) if key.name.is_none() => {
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
    foreign_key_checks: bool,
) -> Result<AlterPlan<'a>, SqlError> {
    let resolved = actions
        .iter()
        .map(|action| resolve_constraint(schema, action))
        .collect::<Result<Vec<_>, _>>()?;
    let actions = resolved.as_slice();
    let copy = copy_reason(schema, actions, foreign_key_checks);
    check_algorithm_and_lock(actions, copy)?;
    check_visible_after(schema, actions)?;
    check_dependencies(schema, actions)?;
    let mut actions = split_added_columns(schema, actions)?;
    plan_constraints(schema, &mut actions);
    drop_readers_first(schema, &mut actions);
    let moves = order_added_columns(schema, &mut actions);
    if has_default_exprs(schema, &actions) {
        actions.push(AlterTableAction::CheckDefaults);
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
        copies: copy != CopyReason::No,
    })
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

/// Turns on `AUTO_INCREMENT` of the column and numbers the rows from 1.
pub(crate) fn number_rows(
    schema: &TableSchema,
    name: &Ident<'_>,
    mut rows: Vec<Vec<Value>>,
) -> Result<(TableSchema, Vec<Vec<Value>>, u64), SqlError> {
    let (index, _) = schema
        .find_column(name.name.as_ref())
        .ok_or_else(|| SqlError::unknown_column(name.name.as_ref(), &schema.name, None))?;
    let mut changed = schema.clone();
    changed.columns[index].auto_increment = true;
    changed.columns[index].not_null = true;
    let column = changed.columns[index].clone();
    for (row, number) in rows.iter_mut().zip(1u64..) {
        row[index] = coerce_for_column(
            sql_value_to_eval_value(Value::UInt(number)),
            &column,
            number as usize,
            true,
        )?;
    }
    let next = rows.len() as u64 + 1;
    Ok((changed, rows, next))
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
