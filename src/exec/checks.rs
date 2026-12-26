//! `CHECK` constraints in `CREATE` and `ALTER TABLE`, and what a new name of the table does to
//! the expressions and the constraints of its definition.

use super::*;
use crate::ast::{AlterTableAction, CheckConstraintAst};
use crate::catalog::CheckConstraintDef;

/// Functions whose result MySQL takes for a condition. Others, such as `ABS` and `IF`, are not
/// one, whatever they return.
const CONDITIONS: [&str; 17] = [
    "IS FALSE",
    "IS TRUE",
    "ISNULL",
    "IS_IPV4",
    "IS_IPV4_COMPAT",
    "IS_IPV4_MAPPED",
    "IS_IPV6",
    "IS_UUID",
    "JSON_CONTAINS",
    "JSON_CONTAINS_PATH",
    "JSON_OVERLAPS",
    "JSON_SCHEMA_VALID",
    "JSON_VALID",
    "MEMBER OF",
    "REGEXP_LIKE",
    "STRCMP",
    "XOR",
];

/// Whether MySQL takes `expr` for a condition. Subqueries are refused for another reason.
pub(super) fn is_condition(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::BoolLit(_)
        | ExprKind::Not(_)
        | ExprKind::IsNull { .. }
        | ExprKind::Between { .. }
        | ExprKind::InList { .. }
        | ExprKind::Like { .. }
        | ExprKind::Regexp { .. }
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. } => true,
        ExprKind::UnaryPos(inner) => is_condition(inner),
        ExprKind::Binary { op, .. } => !matches!(
            op,
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod
        ),
        ExprKind::FuncCall { name, .. } => CONDITIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name)),
        _ => false,
    }
}

fn constraint_error(errno: u16, message: String, span: Option<Span>) -> SqlError {
    SqlError::new(ErrorCategory::Constraint, errno, "HY000", message, span)
}

pub(super) fn not_a_condition(name: &str) -> SqlError {
    let message =
        format!("An expression of non-boolean type specified to a check constraint '{name}'.");
    constraint_error(3812, message, None)
}

/// Error 3821, for `DROP CHECK` and `ALTER CHECK`.
fn check_not_found(name: &Ident<'_>) -> SqlError {
    let message = format!(
        "Check constraint '{}' is not found in the table.",
        name.name
    );
    constraint_error(3821, message, Some(name.span))
}

/// Error 3818 for a check that reads the `AUTO_INCREMENT` column.
pub(crate) fn check_not_read_auto_increment(schema: &TableSchema) -> Result<(), SqlError> {
    let Some(column) = schema.columns.iter().find(|c| c.auto_increment) else {
        return Ok(());
    };
    for check in &schema.check_constraints {
        if check_constraint_references_column(&check.expr_sql, &column.name) {
            return Err(reads_auto_increment(&check.name));
        }
    }
    Ok(())
}

pub(super) fn reads_auto_increment(name: &str) -> SqlError {
    let message = format!("Check constraint '{name}' cannot refer to an auto-increment column.");
    constraint_error(3818, message, None)
}

/// What the generated name of a check starts with.
pub(crate) fn check_prefix(table: &str) -> String {
    format!("{table}_chk_")
}

/// The number that MySQL gives to the next constraint without a name: one more than the highest
/// one behind `prefix` in the `names` that stay.
pub(crate) fn next_number<'n>(prefix: &str, names: impl Iterator<Item = &'n str>) -> u64 {
    let numbers = names.filter_map(|name| {
        let rest = name.strip_prefix(prefix)?;
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..digits].parse::<u64>().ok()
    });
    numbers.max().unwrap_or(0).saturating_add(1)
}

fn new_check(
    schema: &TableSchema,
    name: String,
    check: &CheckConstraintAst<'_>,
    altered: bool,
    ctx: EvalCtx<'_>,
) -> Result<CheckConstraintDef, SqlError> {
    if schema.find_check_constraint(&name).is_some() {
        let span = check.name.as_ref().map(|name| name.span);
        return Err(SqlError::duplicate_check_constraint(&name, span));
    }
    let only_column = check
        .only_column
        .as_ref()
        .map(|column| column.name.as_ref());
    let expr_sql =
        validate_check_constraint_expr(&name, &check.expr_sql, schema, ctx, only_column, altered)?;
    Ok(CheckConstraintDef {
        name,
        expr_sql,
        enforced: check.enforced,
    })
}

/// Adds the checks of `CREATE TABLE`, which are numbered as they are written.
pub(crate) fn add_new_checks<'a, 'c: 'a>(
    schema: &mut TableSchema,
    checks: impl Iterator<Item = &'a CheckConstraintAst<'c>>,
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    let mut checks: Vec<_> = checks.collect();
    checks.sort_by_key(|check| check.span.start);
    let prefix = check_prefix(&schema.name);
    let mut number = 0;
    for check in checks {
        let name = check.name.as_ref().map_or_else(
            || {
                number += 1;
                format!("{prefix}{number}")
            },
            |name| name.name.to_string(),
        );
        let check = new_check(schema, name, check, false, ctx)?;
        schema.check_constraints.push(check);
    }
    schema.sort_checks();
    Ok(())
}

/// Applies `ADD CHECK`, `DROP CHECK` or `ALTER CHECK` to `schema`. `None` if nothing changes.
/// `rows` is only called for a check that they have to satisfy.
pub(crate) fn change_check(
    schema: &TableSchema,
    action: &AlterTableAction<'_>,
    rows: impl FnOnce() -> Result<Vec<Vec<Value>>, SqlError>,
    ctx: EvalCtx<'_>,
) -> Result<Option<TableSchema>, SqlError> {
    let mut changed = schema.clone();
    let checked = match action {
        AlterTableAction::AddCheck(check) => {
            let name = check.name.as_ref().map_or_else(
                || {
                    let prefix = check_prefix(&schema.name);
                    let names = schema.check_constraints.iter().map(|c| c.name.as_str());
                    format!("{prefix}{}", next_number(&prefix, names))
                },
                |name| name.name.to_string(),
            );
            let check = new_check(schema, name, check, true, ctx)?;
            crate::session::new_check_over_keys(schema, &check)?;
            changed.check_constraints.push(check.clone());
            changed.sort_checks();
            check
        }
        AlterTableAction::DropCheck {
            name,
            is_generic_constraint,
        } => {
            let Some((position, _)) = schema.find_check_constraint(&name.name) else {
                return Err(if *is_generic_constraint {
                    SqlError::constraint_does_not_exist(&name.name, Some(name.span))
                } else {
                    check_not_found(name)
                });
            };
            changed.check_constraints.remove(position);
            return Ok(Some(changed));
        }
        AlterTableAction::AlterCheck { name, enforced, .. } => {
            let (position, _) = schema
                .find_check_constraint(&name.name)
                .ok_or_else(|| check_not_found(name))?;
            let check = &mut changed.check_constraints[position];
            if check.enforced == *enforced {
                return Ok(None);
            }
            check.enforced = *enforced;
            check.clone()
        }
        _ => return Ok(None),
    };
    if checked.enforced {
        let only = TableSchema {
            check_constraints: vec![checked],
            ..schema.clone()
        };
        for row in rows()? {
            crate::session::in_session_zone(ctx, &only, &only, row, |row| {
                eval_check_constraints(&only, row, ctx, None)
            })?;
        }
    }
    Ok(Some(changed))
}

/// Finds what `DROP CONSTRAINT` or `ALTER CONSTRAINT` names, which can be a constraint of any
/// kind. Other actions stay as they are.
pub(crate) fn resolve_constraint<'a>(
    schema: &TableSchema,
    action: &AlterTableAction<'a>,
) -> Result<AlterTableAction<'a>, SqlError> {
    let (name, clause) = match action {
        AlterTableAction::DropCheck {
            name,
            is_generic_constraint: true,
        } => (name, "DROP"),
        AlterTableAction::AlterCheck {
            name,
            is_generic_constraint: true,
            ..
        } => (name, "ALTER"),
        _ => return Ok(action.clone()),
    };
    let is_named = |other: &str| name.name.eq_ignore_ascii_case(other);
    let is_check = schema.find_check_constraint(&name.name).is_some();
    let is_foreign = schema.find_foreign_key(&name.name).is_some();
    let is_primary = schema.has_pk() && is_named("PRIMARY");
    let is_unique = schema.indexes.iter().any(|i| i.unique && is_named(&i.name));
    let found = [is_check, is_foreign, is_primary, is_unique];
    match found.into_iter().filter(|found| *found).count() {
        0 => {
            return Err(SqlError::constraint_does_not_exist(
                &name.name,
                Some(name.span),
            ));
        }
        1 => {}
        _ => {
            let message = format!(
                "Table has multiple constraints with the name '{}'. Please use constraint \
                 specific '{clause}' clause.",
                name.name
            );
            return Err(constraint_error(3939, message, Some(name.span)));
        }
    }
    if is_check {
        return Ok(action.clone());
    }
    if clause == "ALTER" {
        let message = format!(
            "Altering constraint enforcement is not supported for the constraint '{}'. \
             Enforcement state alter is not supported for the PRIMARY, UNIQUE and FOREIGN KEY \
             type constraints.",
            name.name
        );
        return Err(constraint_error(3941, message, Some(name.span)));
    }
    Ok(if is_foreign {
        AlterTableAction::DropForeignKey(name.clone())
    } else if is_primary {
        AlterTableAction::DropPrimaryKey(name.span)
    } else {
        AlterTableAction::DropIndex(name.clone())
    })
}

/// Gives the table a new name. Generated names of constraints follow it, as in MySQL.
pub(crate) fn rename_table(schema: &mut TableSchema, new: &str) {
    let old = std::mem::replace(&mut schema.name, new.to_owned());
    let rewrite = |sql: &mut String| *sql = rewrite_check_constraint_table(sql, &old, new);
    for check in &mut schema.check_constraints {
        rewrite(&mut check.expr_sql);
        if let Some(rest) = check.name.strip_prefix(&check_prefix(&old)) {
            check.name = format!("{}{rest}", check_prefix(new));
        }
    }
    schema.sort_checks();
    for column in &mut schema.columns {
        if let Some(generated) = &mut column.generated {
            rewrite(&mut generated.expr_sql);
        }
    }
    for index in &mut schema.indexes {
        for part in &mut index.key_parts {
            if let IndexKeyPart::Expr { expr_sql, .. } = part {
                rewrite(expr_sql);
            }
        }
    }
    let prefix = format!("{old}_ibfk_");
    for key in &mut schema.foreign_keys {
        if let Some(number) = key.name.strip_prefix(&prefix)
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            key.name = format!("{new}_ibfk_{number}");
        }
    }
}
