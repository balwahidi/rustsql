//! `ZEROFILL` columns read as strings. As in MySQL, a string function sees the zeros of the column,
//! also through `IF`, `CASE` and `NULLIF`; the value itself is a number.

use super::*;

/// The digits of a value of `expr` as a string, if it is that of a `ZEROFILL` column.
pub(super) fn width(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    outer: Option<&OuterCtx<'_>>,
) -> Option<u8> {
    let of = |e: &Expr<'_>| width(e, scope, aliases, outer);
    match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            let find = |scope: &QueryScope| {
                let found = scope.resolve_column_or_coalesced(
                    schema.as_deref(),
                    table.as_ref(),
                    column,
                    "field list",
                );
                match found.ok()? {
                    ResolvedCol::Physical { global_idx, .. } => Some(of_column(scope, global_idx)),
                    ResolvedCol::Coalesced(_) => Some(None),
                }
            };
            scope.and_then(find).unwrap_or_else(|| {
                std::iter::successors(outer, |outer| outer.parent)
                    .find_map(|outer| find(outer.scope))
                    .flatten()
            })
        }
        ExprKind::SelectRef(item) => match aliases?.items[*item].kind {
            ExpandedSelectKind::ColumnGlobal(column) => of_column(scope?, column),
            ExpandedSelectKind::Expr(e) => width(e, scope, None, outer),
            ExpandedSelectKind::Coalesced(_) => None,
        },
        ExprKind::UnaryPos(inner) => of(inner),
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("IF") => {
            of_all(args.iter().skip(1), of)
        }
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("NULLIF") => {
            args.first().and_then(of)
        }
        ExprKind::Case {
            when_clauses,
            else_expr,
            ..
        } => of_all(
            when_clauses
                .iter()
                .map(|(_, result)| result)
                .chain(else_expr.as_deref()),
            of,
        ),
        _ => None,
    }
}

/// The digits of the column with this place in the rows of `scope`.
pub(super) fn of_column(scope: &QueryScope, global: usize) -> Option<u8> {
    let (_, column) = find_col_def_by_global(scope, global)?;
    column.zerofill.then_some(column.display_width).flatten()
}

/// The digits that all branches have in common.
fn of_all<'x, 'e: 'x>(
    branches: impl Iterator<Item = &'x Expr<'e>>,
    of: impl Fn(&Expr<'_>) -> Option<u8>,
) -> Option<u8> {
    let mut all = None;
    for branch in branches.filter(|b| !matches!(b.kind, ExprKind::NullLit)) {
        let width = of(branch)?;
        if *all.get_or_insert(width) != width {
            return None;
        }
    }
    all
}

/// An integer as a string with at least this many digits. Other values stay as they are.
pub(super) fn fill(value: EvalValue<'_>, width: u8) -> EvalValue<'_> {
    let number = match value {
        EvalValue::Int(n) => n,
        EvalValue::UInt(n) => n.into(),
        value => return value,
    };
    EvalValue::Text(Cow::Owned(format!(
        "{number:0width$}",
        width = usize::from(width)
    )))
}
