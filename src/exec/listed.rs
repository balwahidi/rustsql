//! How MySQL compares one value with others that it names: the items of an `IN` list, the values of
//! a `WHEN`, and the results of subqueries. Some of this differs from `=`.

use std::borrow::Cow;

use super::scan::is_temporal;
use super::*;

/// The type of an operand, if it can be found.
pub(super) type TypeOf<'f> = dyn Fn(&Expr<'_>) -> Option<ColumnType> + 'f;

const fn is_date_type(col: ColumnType) -> bool {
    matches!(
        col,
        ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
    )
}

/// Whether an operand gives a string, as dates and times also do to MySQL, and if so whether it is
/// a date. `None` if it gives a number.
fn string_operand(expr: &Expr<'_>, type_of: &TypeOf<'_>) -> Option<bool> {
    match &expr.kind {
        ExprKind::StrLit(_) | ExprKind::HexLit(_) | ExprKind::BitLit(_) => Some(false),
        ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::BoolLit(_)
        | ExprKind::UnaryNeg(_)
        | ExprKind::Placeholder(_) => None,
        _ => {
            let col = type_of(expr)?;
            if col.is_text_like()
                || matches!(
                    col,
                    ColumnType::Enum
                        | ColumnType::Set
                        | ColumnType::Binary(_)
                        | ColumnType::VarBinary(_)
                        | ColumnType::Blob
                        | ColumnType::Time
                )
            {
                return Some(false);
            }
            // The type of a `NULLIF` of a date is not one of a date to MySQL.
            is_date_type(col).then(|| !choices::is_nullif(expr))
        }
    }
}

/// Whether any of the operands has a parameter in it.
pub(super) fn has_parameter<'a, 'e: 'a>(mut operands: impl Iterator<Item = &'a Expr<'e>>) -> bool {
    operands.any(|e| expr_any(e, &|kind| matches!(kind, ExprKind::Placeholder(_))))
}

/// Whether an `IN` list compares everything as dates and times: all operands are strings, dates or
/// times, and one of them is a date. Then `'b' IN (date_column, 'c')` is true, as neither is a date.
/// A list of constants that are all dates compares no other way, so it is left as it is.
pub(super) fn compares_as_moments(
    target: &Expr<'_>,
    list: &[Expr<'_>],
    type_of: &TypeOf<'_>,
) -> bool {
    // What a number or a parameter is beside is found without the types of the others.
    let is_number = |e: &Expr<'_>| {
        matches!(
            e.kind,
            ExprKind::IntLit(_)
                | ExprKind::DecLit(_)
                | ExprKind::BoolLit(_)
                | ExprKind::UnaryNeg(_)
                | ExprKind::Placeholder(_)
        )
    };
    let operands = || std::iter::once(target).chain(list);
    if operands().any(is_number) || list.iter().all(is_date_in_text) {
        return false;
    }
    if list.iter().all(is_date_constant)
        && type_of(target).is_some_and(is_date_type)
        && !matches!(target.kind, ExprKind::Placeholder(_))
    {
        return false;
    }
    let mut has_date = false;
    for expr in operands() {
        if matches!(expr.kind, ExprKind::NullLit) {
            continue;
        }
        match string_operand(expr, type_of) {
            Some(is_date) => has_date |= is_date,
            None => return false,
        }
    }
    has_date
}

/// Whether an item is `NULL` or a string that is a whole date.
fn is_date_in_text(item: &Expr<'_>) -> bool {
    match &item.kind {
        ExprKind::NullLit => true,
        ExprKind::StrLit(text) => convert::parse_moment(text).is_some_and(|m| !m.truncated),
        _ => false,
    }
}

/// [`is_date_in_text`], or `DATE '..'` and `TIMESTAMP '..'`.
pub(super) fn is_date_constant(item: &Expr<'_>) -> bool {
    match &item.kind {
        ExprKind::FuncCall { name, .. } => ["DATE LITERAL", "TIMESTAMP LITERAL"]
            .iter()
            .any(|literal| name.eq_ignore_ascii_case(literal)),
        _ => is_date_in_text(item),
    }
}

/// Whether two values that a list compares as dates and times are equal. What is no date is the
/// zero date.
pub(super) fn moments_equal(
    left: &EvalValue<'_>,
    right: &EvalValue<'_>,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<TriBool, SqlError> {
    if matches!(left, EvalValue::Null) || matches!(right, EvalValue::Null) {
        return Ok(TriBool::Unknown);
    }
    let zero = convert::compared_moment("0000-00-00").map_or(i64::MIN, |m| m.micros);
    let place = |value| {
        let place = convert::place_among_dates(value, false, ctx, span)?;
        Ok::<_, SqlError>(if place == convert::NO_MOMENT {
            zero
        } else {
            place
        })
    };
    let (left_place, right_place) = (place(left)?, place(right)?);
    // Strings with a zero month or day are dates only to those that spell the same.
    let is_partial = |place| place != zero && !convert::is_moment(place);
    if is_partial(left_place) || is_partial(right_place) {
        let text = |value| convert::numeric_text(value).map(Cow::into_owned);
        return Ok(TriBool::from_bool(text(left) == text(right)));
    }
    Ok(TriBool::from_bool(left_place == right_place))
}

/// Whether a type is one of strings.
pub(super) fn is_string_type(col: Option<ColumnType>) -> bool {
    col.is_some_and(|col| {
        col.is_text_like()
            || matches!(
                col,
                ColumnType::Enum
                    | ColumnType::Set
                    | ColumnType::Binary(_)
                    | ColumnType::VarBinary(_)
                    | ColumnType::Blob
            )
    })
}

/// A date or time as its text, which is what it is next to a string in a list or a `CASE`.
pub(super) fn as_text(value: &mut EvalValue<'_>) {
    let text = match value {
        EvalValue::Date(days) => format_date(*days),
        EvalValue::DateTime(micros) => format_datetime(*micros),
        EvalValue::Time(micros) => format_time(*micros),
        _ => return,
    };
    *value = EvalValue::Text(Cow::Owned(text));
}

/// [`as_text`] for the value of a column, which has the `digits` of its type after the point.
pub(super) fn as_column_text(value: &mut EvalValue<'_>, digits: impl FnOnce() -> u8) {
    let is_timed = matches!(value, EvalValue::DateTime(_) | EvalValue::Time(_));
    as_text(value);
    if let EvalValue::Text(text) = value
        && is_timed
    {
        let fsp = usize::from(digits().min(6));
        if fsp > 0 {
            let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
            *text = Cow::Owned(format!("{whole}.{:0<fsp$.fsp$}", fraction));
        }
    }
}

/// A `YEAR` next to a date of a subquery: the year without a month and a day.
fn year_as_date<'a>(year: u16) -> EvalValue<'a> {
    let place = convert::compared_moment(&format!("{year:04}-00-00"));
    place.map_or(EvalValue::Null, |m| EvalValue::DateTime(m.micros))
}

/// What the result of a scalar subquery that reads a table is next to the date `other`. MySQL
/// stores it in the type of the date: a year has no month and day, and a time is read as the date
/// that its text spells, which is mostly none.
pub(super) fn result_beside_date(
    expr: &Expr<'_>,
    value: &mut EvalValue<'_>,
    (other_expr, other): (&Expr<'_>, &EvalValue<'_>),
) {
    if !matches!(other, EvalValue::Date(_) | EvalValue::DateTime(_))
        || !matches!(&expr.kind, ExprKind::ScalarSubquery(query) if constants::selected(query).is_none())
        || choices::is_nullif(other_expr)
    {
        return;
    }
    *value = match value {
        EvalValue::Year(year) => year_as_date(*year),
        EvalValue::Time(micros) => {
            let read = convert::compared_moment(&format_time(*micros)).filter(|m| !m.truncated);
            read.map_or(EvalValue::Null, |m| EvalValue::DateTime(m.micros))
        }
        _ => return,
    };
}

/// The two values as columns of these types compare them, which reads no number or string as a
/// date: for a value of each row and one that a subquery selects from each of its rows.
pub(super) fn conform_columns<'a>(left: &mut EvalValue<'a>, right: &mut EvalValue<'a>) {
    match (&*left, &*right) {
        (EvalValue::Date(_) | EvalValue::DateTime(_), EvalValue::Year(year)) => {
            *right = year_as_date(*year);
        }
        (EvalValue::Year(year), EvalValue::Date(_) | EvalValue::DateTime(_)) => {
            *left = year_as_date(*year);
        }
        (a, b) if is_temporal(a) != is_temporal(b) => {
            let other = right.clone();
            convert::beside_column(right, left, || 0);
            convert::beside_column(left, &other, || 0);
        }
        _ => {}
    }
}

/// What a subquery that reads a table selects, if it is one `SELECT` of one expression.
fn selected_of_rows<'q, 'e>(query: &'q QueryBody<'e>) -> Option<&'q Expr<'e>> {
    let QueryBody::Select(select) = query else {
        return None;
    };
    match &select.projection[..] {
        [SelectProjectionItem::Expr { expr, .. }] if select.from.is_some() => Some(expr),
        _ => None,
    }
}

/// MySQL refuses a constant string that is no date next to what `IN`, `ANY` or `ALL` takes from a
/// subquery as one, and the other way round, also if the subquery has no rows. In a `WHERE` it
/// rewrites `ALL` and `ANY` that order to a `MIN` or `MAX`, which refuses nothing.
#[allow(clippy::too_many_arguments)] // the operands and what is known of them
pub(super) fn reject_no_date(
    (target, value): (&Expr<'_>, &EvalValue<'_>),
    query: &QueryBody<'_>,
    is_rewritten: bool,
    scope: Option<&QueryScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&mut SubqueryExecCtx<'_, '_>>,
    span: Span,
) -> Result<(), SqlError> {
    let Some(selected) = selected_of_rows(query) else {
        return Ok(());
    };
    if is_rewritten || ctx.config.functions.strict_writes() {
        return Ok(());
    }
    let is_no_date = |text: &str| convert::compared_moment(text).is_none();
    // What a function such as `USER()` gives is not refused.
    let is_literal = |e: &Expr<'_>| {
        matches!(
            e.kind,
            ExprKind::StrLit(_) | ExprKind::HexLit(_) | ExprKind::BitLit(_)
        )
    };
    let (col_type, text, span) = if is_literal(selected) {
        let constant = eval_expr_inner(selected, None, EvalSource::None, None, ctx, params, "")?;
        match convert::numeric_text(&constant) {
            Some(text) if !convert::is_plain_number(&constant) && is_no_date(&text) => {
                let col_type = operand_type(target, scope, ctx, params, subq.as_deref())
                    .filter(|_| !choices::is_nullif(target));
                (col_type, text.into_owned(), selected.span)
            }
            _ => return Ok(()),
        }
    } else {
        let text =
            convert::numeric_text(value).filter(|text| is_literal(target) && is_no_date(text));
        let (Some(text), Some(sq)) = (text, subq) else {
            return Ok(());
        };
        // The types of a correlated subquery would be found again for each outer row.
        if !sq.uncorrelated.contains(&(span.start, span.end)) || choices::is_nullif(selected) {
            return Ok(());
        }
        let parent = sq.outer.map(OuterScope::Ctx);
        let child = scope.map(|scope| OuterScope::Scope {
            scope,
            parent: parent.as_ref(),
        });
        let outer = child.as_ref().or(parent.as_ref());
        let columns =
            infer_query_body_columns(sq.store, query, ctx, params, outer, sq.ctes, sq.depth + 1);
        let col_type = columns.ok().and_then(|columns| match columns.as_slice() {
            [column] => Some(column.meta.col_type),
            _ => None,
        });
        (col_type, text.into_owned(), target.span)
    };
    match col_type {
        Some(ColumnType::Date) => Err(constants::wrong_value("DATE", &text, span)),
        Some(ColumnType::DateTime | ColumnType::Timestamp) => {
            Err(constants::wrong_value("DATETIME", &text, span))
        }
        _ => Ok(()),
    }
}

/// A hexadecimal literal that a subquery selects from a table is a number next to a number, as one
/// that it selects without a table. `is_number` tells the type of the operand beside it: the set is
/// the same for every row.
pub(super) fn numbers_of_literal(
    query: &QueryBody<'_>,
    is_number: impl FnOnce() -> bool,
    rows: &mut [Vec<Value>],
) {
    let literal = selected_of_rows(query)
        .filter(|e| matches!(e.kind, ExprKind::HexLit(_) | ExprKind::BitLit(_)));
    let Some(literal) = literal.filter(|_| is_number()) else {
        return;
    };
    for value in rows.iter_mut().flatten() {
        if let Value::Bytes(bytes) = value {
            let bytes = EvalValue::Bytes(Cow::Borrowed(bytes.as_ref()));
            match convert::literal_number(literal, bytes) {
                EvalValue::UInt(n) => *value = Value::UInt(n),
                EvalValue::Int(n) => *value = Value::BigInt(n as i64),
                _ => {}
            }
        }
    }
}

/// Whether a subquery selects a column of a table as it is, whose years a constant reads.
pub(super) fn selects_column(query: &QueryBody<'_>) -> bool {
    selected_of_rows(query).is_some_and(|e| matches!(e.kind, ExprKind::Column { .. }))
}

/// Whether the value of a column and one that a subquery selects can need [`conform_columns`], or
/// be equal as a date and a time, so that they cannot be looked up by their values.
pub(super) fn differ_in_time(left: &EvalValue<'_>, right: Option<&Value>) -> bool {
    let Some(right) = right.map(value_to_eval) else {
        return false;
    };
    is_temporal(left) != is_temporal(&right)
        || matches!(left, EvalValue::Time(_)) != matches!(right, EvalValue::Time(_))
}

/// A number or string next to the years of a subquery as a year. `None` if it stays as it is.
pub(super) fn as_year(value: &EvalValue<'_>, beside: Option<&Value>) -> Option<EvalValue<'static>> {
    let is_read = matches!(beside, Some(Value::Year(_)))
        && matches!(
            value,
            EvalValue::Int(_) | EvalValue::UInt(_) | EvalValue::Decimal(_) | EvalValue::Text(_)
        );
    match convert::year_of(value).filter(|_| is_read)? {
        EvalValue::Int(year) => u16::try_from(year).ok().map(EvalValue::Year),
        _ => None,
    }
}

/// Whether a constant is a time and nothing else, as `'10:00'`, unlike a date with a time.
pub(super) fn is_only_a_time(value: &EvalValue<'_>) -> bool {
    convert::text_next_to_temporal(value).is_some_and(|text| {
        parse_time_str(&text).is_ok() && !text.trim_start_matches('-').contains('-')
    })
}
