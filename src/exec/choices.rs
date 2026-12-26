//! `IF` and `CASE` where a number or a date is expected.
//!
//! The type of the whole expression decides what it gives as a value: `IF(a, enum_column, 'x')` is
//! a string. MySQL computes with the chosen branch itself instead, so that `IF(a, enum_column, 'x')
//! + 0` adds to the index of the member, and `IF(a, date_column, 5) + 0` to the digits of the date.
//!
//! `COALESCE` and `IFNULL` do so with dates next to a number, but not in sums: `COALESCE(date_column,
//! datetime_column) < 20240105` has no time of day if the date is not `NULL`.

use super::*;
use crate::exec::scan::{is_temporal, is_temporal_type};

/// The row that an expression is evaluated for, and the rest of what [`eval_expr_with_upsert`]
/// needs.
#[derive(Clone, Copy)]
pub(super) struct Row<'c, 'a, 'u> {
    pub scope: Option<&'c QueryScope>,
    pub src: EvalSource<'a>,
    pub aliases: Option<&'c AliasMap<'a>>,
    pub ctx: EvalCtx<'c>,
    pub params: &'a [Value],
    pub context: &'c str,
    pub upsert: Option<UpsertEvalCtx<'a, 'u>>,
}

impl<'c, 'a> Row<'c, 'a, 'c> {
    /// A row of a group, for the argument of an aggregate.
    pub(super) fn of_group(
        scope: Option<&'c QueryScope>,
        row: &'a [Value],
        ctx: EvalCtx<'c>,
        params: &'a [Value],
    ) -> Self {
        Self {
            scope,
            src: EvalSource::Row(row),
            aliases: None,
            ctx,
            params,
            context: "field list",
            upsert: None,
        }
    }
}

/// The value of an operand of a comparison or a sum.
#[derive(Clone)]
pub(super) struct Operand<'a> {
    pub value: EvalValue<'a>,
    /// The days of the `DATE` that it is next to a number, if the type of a `COALESCE`, `IFNULL` or
    /// `NULLIF` gives that date a time of day in `value`.
    date: Option<i32>,
    /// A TIME parameter promoted to DATETIME has no calendar day when
    /// compared to another TIME parameter.
    time_param: Option<i64>,
    /// A choice formatted a temporal branch as text for display.
    temporal_text: bool,
}

impl<'a> From<EvalValue<'a>> for Operand<'a> {
    fn from(value: EvalValue<'a>) -> Self {
        Self {
            value,
            date: None,
            time_param: None,
            temporal_text: false,
        }
    }
}

impl<'a> Operand<'a> {
    /// What it is next to a number.
    pub(super) fn beside_number(self) -> EvalValue<'a> {
        self.date.map_or(self.value, EvalValue::Date)
    }

    /// The `value` that a function gives for this one of its arguments.
    fn given_as(&self, value: EvalValue<'a>) -> Self {
        let date = match (&value, &self.value) {
            (EvalValue::DateTime(_), EvalValue::Date(date)) => Some(*date),
            (EvalValue::DateTime(_), _) => self.date,
            _ => None,
        };
        let time_param = self
            .time_param
            .filter(|_| matches!(value, EvalValue::DateTime(_)));
        Self {
            temporal_text: matches!(value, EvalValue::Text(_))
                && (self.temporal_text || scan::is_temporal(&self.value)),
            value,
            date,
            time_param,
        }
    }
}

/// The values of the two operands of a comparison next to each other.
pub(super) fn together<'a>(
    (left, l): (&Expr<'_>, Operand<'a>),
    (right, r): (&Expr<'_>, Operand<'a>),
) -> (EvalValue<'a>, EvalValue<'a>) {
    if let Some(time) = l.time_param
        && matches!(right.kind, ExprKind::Placeholder(_))
        && matches!(r.value, EvalValue::Time(_))
    {
        return (EvalValue::Time(time), r.value);
    }
    if let Some(time) = r.time_param
        && matches!(left.kind, ExprKind::Placeholder(_))
        && matches!(l.value, EvalValue::Time(_))
    {
        return (l.value, EvalValue::Time(time));
    }
    let r_is_number = l.date.is_some() && is_number_beside(right, &r.value, left);
    let l_is_number = r.date.is_some() && is_number_beside(left, &l.value, right);
    let value = |operand: Operand<'a>, beside_number| match beside_number {
        true => operand.beside_number(),
        false => operand.value,
    };
    (value(l, r_is_number), value(r, l_is_number))
}

/// Whether the `value` of an operand is a number next to a date or time `other`. A parameter is not:
/// it takes the type of what it is compared with, which a `NULLIF` and another parameter do not
/// have.
pub(super) fn is_number_beside(expr: &Expr<'_>, value: &EvalValue<'_>, other: &Expr<'_>) -> bool {
    convert::is_plain_number(value)
        && (!matches!(expr.kind, ExprKind::Placeholder(_))
            || is_nullif(other)
            || matches!(other.kind, ExprKind::Placeholder(_)))
}

/// The operand of a comparison that `expr` stands for, behind an alias or a plus sign.
pub(super) fn named<'x, 'a: 'x>(
    expr: &'x Expr<'a>,
    aliases: Option<&AliasMap<'a>>,
) -> &'x Expr<'a> {
    /// A column of a `*`, which has no expression of its own.
    const COLUMN: &Expr<'static> = &Expr {
        kind: ExprKind::Column {
            schema: None,
            table: None,
            column: Ident {
                name: Cow::Borrowed(""),
                quoted: false,
                span: Span::new(0, 0, 0, 0),
            },
        },
        span: Span::new(0, 0, 0, 0),
    };
    let expr = selected(expr, aliases);
    match expr.kind {
        ExprKind::SelectRef(item)
            if aliases.is_some_and(|a| {
                matches!(a.items[item].kind, ExpandedSelectKind::ColumnGlobal(_))
            }) =>
        {
            COLUMN
        }
        _ => expr,
    }
}

/// [`named`] next to `other`. Next to a parameter a column behind an alias or a plus sign is not read
/// as a column.
pub(super) fn named_beside<'x, 'a: 'x>(
    expr: &'x Expr<'a>,
    other: &Expr<'_>,
    aliases: Option<&AliasMap<'a>>,
) -> &'x Expr<'a> {
    let operand = named(expr, aliases);
    match (&operand.kind, &other.kind) {
        (ExprKind::Column { .. }, ExprKind::Placeholder(_)) => expr,
        _ => operand,
    }
}

/// Whether an operand is a column of a table.
pub(super) fn is_stored_column(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
) -> bool {
    let Some(scope) = scope else { return false };
    let global = match &selected(expr, aliases).kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            match scope.resolve_column_or_coalesced(
                schema.as_deref(),
                table.as_ref(),
                column,
                "field list",
            ) {
                Ok(ResolvedCol::Physical { global_idx, .. }) => global_idx,
                _ => return false,
            }
        }
        ExprKind::SelectRef(item) => match aliases.map(|a| &a.items[*item].kind) {
            Some(ExpandedSelectKind::ColumnGlobal(global)) => *global,
            _ => return false,
        },
        _ => return false,
    };
    find_col_def_by_global(scope, global).is_some_and(|(table, _)| table.is_user_table())
}

/// Like [`named`], but the alias of a column of a `*` stays an alias, whose type can be found.
pub(super) fn selected<'x, 'a: 'x>(
    mut expr: &'x Expr<'a>,
    aliases: Option<&AliasMap<'a>>,
) -> &'x Expr<'a> {
    loop {
        expr = match &expr.kind {
            ExprKind::UnaryPos(operand) => operand,
            ExprKind::SelectRef(item) => match aliases.map(|a| &a.items[*item].kind) {
                Some(ExpandedSelectKind::Expr(selected)) => selected,
                _ => return expr,
            },
            _ => return expr,
        }
    }
}

/// `COALESCE` and `IFNULL`: the first argument that is not `NULL`.
pub(super) fn first_of<'a>(
    call: &mut functions::Call<'_, 'a, '_, '_, '_>,
) -> Result<Operand<'a>, SqlError> {
    for i in 0..call.args.len() {
        let mut given = call.operand(i)?;
        if matches!(given.value, EvalValue::Null) {
            continue;
        }
        let date = match given.value {
            EvalValue::Date(date) => Some(date),
            _ => given.date,
        };
        if let EvalValue::Time(time) = given.value
            && matches!(call.args[i].kind, ExprKind::Placeholder(_))
        {
            given.time_param = Some(time);
        }
        let value = std::mem::replace(&mut given.value, EvalValue::Null);
        let value = call.result(value, i, 0, Digits::OfType)?;
        given.date = date;
        return Ok(given.given_as(value));
    }
    Ok(EvalValue::Null.into())
}

/// `NULLIF`: the first argument, unless both are equal.
pub(super) fn nullif<'a>(
    call: &mut functions::Call<'_, 'a, '_, '_, '_>,
) -> Result<Operand<'a>, SqlError> {
    let functions::Call {
        args, span, ctx, ..
    } = *call;
    let (first, second) = (call.collation(0)?, call.collation(1)?);
    let collation = resolve_binary_collation(first, second, Some(span))?.collation;
    let given = call.operand(0)?;
    if matches!(given.value, EvalValue::Null) {
        return Ok(given);
    }
    let [first, second] = [0, 1].map(|i| named(&args[i], call.aliases));
    let (mut x, mut y) = together((first, given.clone()), (second, call.operand(1)?));
    if given.temporal_text
        && is_choice(first)
        && convert::is_plain_number(&y)
        && let EvalValue::Text(text) = &x
        && let Some(moment) = convert::parse_moment(text).filter(|m| !m.truncated)
        && (moment.has_time || has_nullif_branch(first))
    {
        let date = if moment.has_time {
            EvalValue::DateTime(moment.micros)
        } else {
            EvalValue::Date(moment.micros.div_euclid(MICROS_PER_DAY) as i32)
        };
        x = convert::temporal_number(&date);
    }
    if matches!(first.kind, ExprKind::Placeholder(_))
        && let EvalValue::DateTime(micros) = x
        && matches!(y, EvalValue::Time(_))
    {
        x = EvalValue::Time(micros.rem_euclid(MICROS_PER_DAY));
    }
    let digits = |i: usize| call.arg_types().map_or(0, |types| types[i].fsp);
    conform((first, &mut x), (second, &mut y), ctx, digits);
    reject_invalid_temporal((first, &x), (second, &y), ctx, call.aliases)?;
    let is_equal = compare_eval_values_collated(&x, &y, BinaryOp::Eq, collation, ctx, span)?;
    Ok(match is_equal.is_true() {
        true => EvalValue::Null.into(),
        false => given,
    })
}

/// What the number of an operand is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    /// Arithmetic: a date or time is the number of its digits, with as many after the point as its
    /// type has.
    Compute,
    /// Anything else: a date or time stays one.
    Read,
}

type Subqueries<'x, 's, 'q> = Option<&'x mut SubqueryExecCtx<'s, 'q>>;

/// A value that is compared with several others, as in an `IN` list or a `CASE`. As in MySQL, it is
/// evaluated once for all numbers, and once for the rest.
pub(super) struct Compared<'r, 'x, 'a, 'c> {
    row: &'r Row<'x, 'a, 'c>,
    expr: &'a Expr<'a>,
    is_read_by_use: bool,
    operand: Option<Operand<'a>>,
    number: Option<EvalValue<'a>>,
}

impl<'r, 'x, 'a, 'c> Compared<'r, 'x, 'a, 'c> {
    pub(super) fn new(row: &'r Row<'x, 'a, 'c>, expr: &'a Expr<'a>) -> Self {
        Self {
            row,
            expr,
            is_read_by_use: row.is_read_by_use(expr),
            operand: None,
            number: None,
        }
    }

    /// The value next to anything but a number.
    pub(super) fn operand(
        &mut self,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<&Operand<'a>, SqlError> {
        let operand = match self.operand.take() {
            Some(operand) => operand,
            None => self.row.operand(self.expr, subq.as_deref_mut())?,
        };
        Ok(self.operand.insert(operand))
    }

    /// The value next to a number, if it depends on its use.
    pub(super) fn number(
        &mut self,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<Option<EvalValue<'a>>, SqlError> {
        if self.is_read_by_use && self.number.is_none() {
            let (row, expr) = (self.row.behind(self.expr)).unwrap_or((*self.row, self.expr));
            self.number = Some(row.read_number(expr, subq)?);
        }
        Ok(self.number.clone())
    }

    /// The value of `item` and the number to compare with it, if `item` is a number that can be
    /// known before the value is evaluated.
    pub(super) fn number_first(
        &mut self,
        item: &'a Expr<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<Option<(EvalValue<'a>, EvalValue<'a>)>, SqlError> {
        let has_state = |kind: &ExprKind<'_>| {
            is_user_var_assign(kind)
                || matches!(kind, ExprKind::UserVar(_) | ExprKind::SelectRef(_))
        };
        if !self.is_read_by_use
            || self.operand.is_some()
            || self.row.is_read_by_use(item)
            || expr_has_subquery(item)
            || expr_is_volatile(item)
            || has_part(item, &has_state)
        {
            return Ok(None);
        }
        let value = self.row.value(item, subq.as_deref_mut())?;
        if !convert::is_plain_number(&value) {
            return Ok(None);
        }
        Ok(self.number(subq)?.map(|number| (value, number)))
    }

    /// The value and that of `item`, each as it is next to the other. `value` is that of
    /// [`Self::operand`].
    fn beside(
        &mut self,
        value: Operand<'a>,
        item: &'a Expr<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<(Operand<'a>, Operand<'a>), SqlError> {
        if !self.is_read_by_use {
            return Ok((value, self.row.operand(item, subq.as_deref_mut())?));
        }
        if self.row.is_read_by_use(item) {
            return Ok((value.clone(), {
                let item =
                    (self.row).next_to(item, self.expr, &value.value, subq.as_deref_mut())?;
                item.into()
            }));
        }
        let item_value = self.row.operand(item, subq.as_deref_mut())?;
        let value = match &item_value.value {
            other if convert::is_plain_number(other) => {
                self.number(subq)?.map_or(value, Operand::from)
            }
            EvalValue::Date(_) | EvalValue::DateTime(_) if !expr_has_user_var_assign(self.expr) => {
                let read =
                    (self.row).next_to(self.expr, item, &item_value.value, subq.as_deref_mut())?;
                read.into()
            }
            _ => value,
        };
        Ok((value, item_value))
    }
}

impl<'a> Row<'_, 'a, '_> {
    pub(super) fn value(
        &self,
        expr: &'a Expr<'a>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        eval_expr_with_upsert(
            expr,
            self.scope,
            self.src,
            self.aliases,
            self.ctx,
            self.params,
            self.context,
            self.upsert,
            subq,
        )
    }

    /// The expression whose value is read by its use, and the row to evaluate it for, if an alias or
    /// a plus sign stands for one.
    fn behind(&self, mut expr: &'a Expr<'a>) -> Option<(Self, &'a Expr<'a>)> {
        let mut row = *self;
        loop {
            expr = match &expr.kind {
                ExprKind::UnaryPos(operand) => operand,
                ExprKind::SelectRef(item) => {
                    let aliases = row.aliases?;
                    if aliases.projected.is_some_and(|p| p.get(*item).is_some()) {
                        return None;
                    }
                    row.aliases = None;
                    match aliases.items[*item].kind {
                        ExpandedSelectKind::Expr(selected) => selected,
                        _ => return None,
                    }
                }
                _ => {
                    return (is_read_by_use(expr) || passes_a_date_on(expr)).then_some((row, expr));
                }
            }
        }
    }

    /// [`is_read_by_use`], also behind an alias or a plus sign.
    pub(super) fn is_read_by_use(&self, expr: &'a Expr<'a>) -> bool {
        match expr.kind {
            ExprKind::SelectRef(_) | ExprKind::UnaryPos(_) => {
                (self.behind(expr)).is_some_and(|(_, expr)| is_read_by_use(expr))
            }
            _ => is_read_by_use(expr),
        }
    }

    /// The value of an operand. Its expression is evaluated once.
    pub(super) fn operand(
        &self,
        expr: &'a Expr<'a>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<Operand<'a>, SqlError> {
        match &expr.kind {
            ExprKind::FuncCall { name, args } if passes_a_date_on(expr) => {
                let mut call = self.call(name, args, expr.span, subq);
                let operand = match is_nullif(expr) {
                    true => nullif(&mut call)?,
                    false => first_of(&mut call)?,
                };
                self.ctx.config.functions.check_failure(expr.span)?;
                Ok(operand)
            }
            ExprKind::SelectRef(_) | ExprKind::UnaryPos(_) => match self.behind(expr) {
                Some((row, expr)) if passes_a_date_on(expr) => row.operand(expr, subq),
                _ => self.value(expr, subq).map(Operand::from),
            },
            _ => self.value(expr, subq).map(Operand::from),
        }
    }

    /// The value of an argument of a function that gives one of them.
    pub(super) fn argument_to_give(
        &self,
        expr: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<Operand<'a>, SqlError> {
        let (row, expr) = match self.behind(expr) {
            Some((row, choice)) if is_choice(choice) => (row, choice),
            _ => (*self, expr),
        };
        if !is_choice(expr) {
            return row.operand(expr, subq);
        }
        let Some(chosen) = row.chosen(expr, subq.as_deref_mut())? else {
            return Ok(EvalValue::Null.into());
        };
        let given = row.argument_to_give(chosen, subq.as_deref_mut())?;
        let value = row.as_result_of(expr, given.value.clone(), chosen, &mut subq)?;
        Ok(given.given_as(value))
    }

    fn call<'x, 's, 'q>(
        &self,
        name: &'x str,
        args: &'a [Expr<'a>],
        span: Span,
        subq: Subqueries<'x, 's, 'q>,
    ) -> functions::Call<'x, 'a, 'x, 's, 'q>
    where
        Self: 'x,
    {
        functions::Call {
            name,
            args,
            span,
            scope: self.scope,
            src: self.src,
            aliases: self.aliases,
            ctx: self.ctx,
            params: self.params,
            context: self.context,
            upsert: self.upsert,
            subq,
            compiled: None,
            memory: None,
        }
    }

    fn common_type(
        &self,
        expr: &Expr<'_>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<CommonType, SqlError> {
        common_type(
            branches(expr).into_iter(),
            Digits::OfBranch,
            self.scope,
            self.aliases,
            self.ctx,
            self.params,
            subq,
        )
    }

    /// The value of an expression where a number is expected.
    pub(super) fn number(
        &self,
        expr: &'a Expr<'a>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        self.number_for(Use::Read, expr, subq)
    }

    pub(super) fn number_for(
        &self,
        what_for: Use,
        expr: &'a Expr<'a>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let (row, expr) = self.behind(expr).unwrap_or((*self, expr));
        row.number_of(what_for, expr, subq)
    }

    fn number_of(
        &self,
        what_for: Use,
        expr: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let nullif = value_of_nullif(expr);
        if let Some(value) = nullif
            && is_choice(value)
            && !matches!(self.value(expr, subq.as_deref_mut())?, EvalValue::Null)
        {
            return self.number_for(what_for, value, subq);
        }
        if nullif.is_some() || !is_choice(expr) {
            if nullif.is_none()
                && let Some(number) = self.number_of_dates(expr, &mut subq)?
            {
                return Ok(number);
            }
            let operand = self.operand(expr, subq.as_deref_mut())?;
            let value = if what_for == Use::Read {
                operand.beside_number()
            } else if exact_time::is_time(&operand.value) {
                exact_time::number(operand.value, self.fraction_digits(expr, &subq))
            } else {
                operand.value
            };
            return Ok(convert::operand_number(expr, value));
        }
        let Some(chosen) = self.chosen(expr, subq.as_deref_mut())? else {
            return Ok(EvalValue::Null);
        };
        let value = self.number_for(what_for, chosen, subq.as_deref_mut())?;
        if what_for == Use::Read
            && is_nullif(chosen)
            && matches!(value, EvalValue::Date(_) | EvalValue::DateTime(_))
        {
            return Ok(convert::temporal_number(&value));
        }
        if matches!(value, EvalValue::Null) {
            return Ok(value);
        }
        Ok(match self.common_type(expr, &mut subq)? {
            CommonType::Text(_) => convert::number_of_string(value),
            // A date and a time are numbers of their own digits.
            CommonType::DateTime { .. } if what_for == Use::Read => value,
            CommonType::DateTime { .. } => {
                exact_time::with_digits(value, self.fraction_digits(expr, &subq))
            }
            result => result.convert(value),
        })
    }

    /// The number of a `GREATEST` or `LEAST` that compares its arguments as dates.
    fn number_of_dates(
        &self,
        expr: &'a Expr<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<Option<EvalValue<'a>>, SqlError> {
        let ExprKind::FuncCall { name, args } = &expr.kind else {
            return Ok(None);
        };
        if !is_extremum(name) {
            return Ok(None);
        }
        let mut call = self.call(name, args, expr.span, subq.as_deref_mut());
        functions::compare::number_of_dates(&mut call)
    }

    /// How many fraction digits the type of a date or time has.
    fn fraction_digits(&self, expr: &Expr<'_>, subq: &Subqueries<'_, '_, '_>) -> u8 {
        exact_time::fraction_digits(
            expr,
            self.scope,
            self.aliases,
            self.ctx,
            self.params,
            subq.as_deref(),
        )
    }

    /// The value of the `operand` of `expr`, a sign, a `CAST` or the like.
    pub(super) fn operand_of(
        &self,
        expr: &Expr<'_>,
        operand: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let reads_number = match &expr.kind {
            ExprKind::UnaryNeg(_) => true,
            ExprKind::Cast { target, .. } => matches!(
                target,
                CastType::Decimal { .. }
                    | CastType::Double
                    | CastType::Float
                    | CastType::Signed
                    | CastType::Unsigned
            ),
            _ => false,
        };
        if reads_number && let Some(number) = self.number_of_dates(operand, &mut subq)? {
            return Ok(number);
        }
        if reads_number && !is_choice(operand) {
            let operand = self.operand(operand, subq)?;
            return Ok(match &expr.kind {
                // Whole numbers are read with the time.
                ExprKind::Cast {
                    target: CastType::Signed | CastType::Unsigned,
                    ..
                } => operand.value,
                _ => operand.beside_number(),
            });
        }
        let is_number = is_choice(operand)
            && match &expr.kind {
                ExprKind::UnaryNeg(_) => true,
                ExprKind::Cast { target, .. } => match target {
                    CastType::Decimal { .. } | CastType::Double | CastType::Float => true,
                    // These read a string up to its first other character, unlike a date.
                    CastType::Signed | CastType::Unsigned => {
                        matches!(
                            self.common_type(operand, &mut subq)?,
                            CommonType::DateTime { .. }
                        )
                    }
                    _ => false,
                },
                _ => false,
            };
        if is_number {
            self.number_for(Use::Read, operand, subq)
        } else {
            self.value(operand, subq)
        }
    }

    /// The argument of an aggregate that computes.
    pub(super) fn argument(
        &self,
        expr: &'a Expr<'a>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if is_choice(expr) {
            return self.number_for(Use::Compute, expr, subq);
        }
        let value = self.value(expr, subq)?;
        Ok(convert::own_number(expr, value))
    }

    /// The values of operands that compare as numbers if the others are numbers.
    pub(super) fn numbers_together<const N: usize>(
        &self,
        operands: [&'a Expr<'a>; N],
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<[EvalValue<'a>; N], SqlError> {
        if !operands.iter().any(|e| self.is_read_by_use(e)) {
            return self.beside_numbers(operands, subq);
        }
        let mut values = [const { EvalValue::Null }; N];
        let is_deferred = |e| self.is_read_by_use(e) && !expr_has_user_var_assign(e);
        for (value, expr) in values.iter_mut().zip(operands) {
            if !is_deferred(expr) {
                *value = self.value(expr, subq.as_deref_mut())?;
            }
        }
        if !operands.iter().any(|e| is_deferred(e)) {
            return Ok(values);
        }
        let known = || {
            operands
                .iter()
                .zip(&values)
                .filter(|(e, _)| !is_deferred(e))
        };
        let is_number = |v: &EvalValue<'_>| convert::is_plain_number(v);
        let is_parameter = |e: &Expr<'_>| matches!(e.kind, ExprKind::Placeholder(_));
        // One number makes all of them numbers, and parameters only if nothing else has a type.
        let numbers = known().any(|(e, v)| is_number(v) && !is_parameter(e))
            || known().any(|(_, v)| is_number(v))
                && known().all(|(_, v)| is_number(v) || matches!(v, EvalValue::Null));
        for (value, expr) in values.iter_mut().zip(operands) {
            if is_deferred(expr) {
                *value = match numbers {
                    true => self.read_number(expr, subq)?,
                    false => self.value(expr, subq.as_deref_mut())?,
                };
            }
        }
        Ok(values)
    }

    /// The values of `operands`, with the dates of [`Operand`] next to a number.
    fn beside_numbers<const N: usize>(
        &self,
        operands: [&'a Expr<'a>; N],
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<[EvalValue<'a>; N], SqlError> {
        let mut values = [const { None }; N];
        for (value, expr) in values.iter_mut().zip(operands) {
            *value = Some(self.operand(expr, subq.as_deref_mut())?);
        }
        let values = values.map(|value| value.expect("each operand has a value"));
        // One number makes all of them numbers.
        let are_numbers = (values.iter().zip(operands)).any(|(v, expr)| {
            convert::is_plain_number(&v.value) && !matches!(expr.kind, ExprKind::Placeholder(_))
        });
        Ok(values.map(|v| match are_numbers {
            true => v.beside_number(),
            false => v.value,
        }))
    }

    /// The value of an operand that can depend on its use, next to a number.
    fn read_number(
        &self,
        expr: &'a Expr<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let (row, expr) = self.behind(expr).unwrap_or((*self, expr));
        if is_choice(expr) {
            return row.number_for(Use::Read, expr, subq.as_deref_mut());
        }
        if let Some(number) = row.number_of_dates(expr, subq)? {
            return Ok(number);
        }
        Ok(row.operand(expr, subq.as_deref_mut())?.beside_number())
    }

    /// The value of an operand next to `other`: a number next to a number, and a date next to a
    /// date.
    pub(super) fn beside(
        &self,
        expr: &'a Expr<'a>,
        other: &EvalValue<'_>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if convert::is_plain_number(other) {
            return self.number_for(Use::Read, expr, subq);
        }
        if !matches!(other, EvalValue::Date(_) | EvalValue::DateTime(_)) {
            let value = self.value(expr, subq.as_deref_mut())?;
            if self.ctx.config.functions.strict_writes()
                && matches!(other, EvalValue::Time(_))
                && let EvalValue::Text(text) = &value
                && convert::time_of_text(text).is_none()
                && branches(expr)
                    .iter()
                    .any(|branch| matches!(branch.kind, ExprKind::Placeholder(_)))
                && branches(expr).iter().any(|branch| {
                    operand_type(branch, self.scope, self.ctx, self.params, subq.as_deref())
                        == Some(ColumnType::Time)
                })
            {
                convert::truncated(
                    self.ctx,
                    format!("Truncated incorrect time value: '{text}'"),
                    expr.span,
                )?;
            }
            return Ok(value);
        }
        let own_type = self.common_type(expr, &mut subq)?;
        if matches!(
            own_type,
            CommonType::Decimal(..) | CommonType::Integer { .. } | CommonType::Double { .. }
        ) {
            return self.value(expr, subq);
        }
        let mut chosen = expr;
        while is_choice(chosen) {
            match self.chosen(chosen, subq.as_deref_mut())? {
                Some(branch) => chosen = branch,
                None => return Ok(EvalValue::Null),
            }
        }
        let value = self.value(chosen, subq.as_deref_mut())?;
        let has_only_literals = || {
            branches(expr).iter().all(|branch| {
                matches!(
                    branch.kind,
                    ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::StrLit(_)
                )
            })
        };
        // A number compares with a date as a number. Only the string of an expression that reads
        // rows has to be a date.
        if has_only_literals()
            || convert::is_plain_number(&value)
                && !matches!(own_type, CommonType::Text(_) | CommonType::DateTime { .. })
        {
            return Ok(value);
        }
        // Validate the selected numeric branch as text before a failed date
        // conversion can silently turn it into NULL.
        let mixes_time_and_number = || {
            let mut time = false;
            let mut number = false;
            for branch in branches(expr) {
                match operand_type(branch, self.scope, self.ctx, self.params, subq.as_deref()) {
                    Some(ColumnType::Time) => time = true,
                    Some(t) if t.is_number() => number = true,
                    _ => {}
                }
            }
            time && number
        };
        let value = if self.ctx.config.functions.strict_writes()
            && matches!(own_type, CommonType::Text(_))
            && (convert::is_plain_number(&value) && matches!(chosen.kind, ExprKind::Placeholder(_))
                || (matches!(value, EvalValue::Int(_) | EvalValue::UInt(_))
                    || matches!(expr.kind, ExprKind::Case { .. })
                        && convert::is_plain_number(&value))
                    && matches!(chosen.kind, ExprKind::Column { .. })
                || (convert::is_plain_number(&value) || matches!(value, EvalValue::Time(_)))
                    && mixes_time_and_number())
        {
            EvalValue::Text(Cow::Owned(eval_value_to_string(&value)))
        } else {
            value
        };
        convert::moment_or_null(
            value,
            matches!(other, EvalValue::Date(_)),
            self.ctx,
            expr.span,
        )
    }

    /// The values of the two operands of a comparison.
    pub(super) fn both(
        &self,
        left: &'a Expr<'a>,
        right: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<(Operand<'a>, Operand<'a>), SqlError> {
        let (is_left, is_right) = (self.is_read_by_use(left), self.is_read_by_use(right));
        if !is_left && !is_right {
            let l = self.operand(left, subq.as_deref_mut())?;
            return Ok((l, self.operand(right, subq)?));
        }
        // What the other operand is decides how a choice is read.
        if is_left && !is_right && !expr_has_user_var_assign(left) {
            let r = self.operand(right, subq.as_deref_mut())?;
            return Ok((self.next_to(left, right, &r.value, subq)?.into(), r));
        }
        let l = self.operand(left, subq.as_deref_mut())?;
        let r = if is_right {
            self.next_to(right, left, &l.value, subq)?.into()
        } else {
            self.operand(right, subq)?
        };
        Ok((l, r))
    }

    /// The value of a choice next to the value of `other`. If it is a string by its type, it has no
    /// time next to a `DATE` (see [`dates`]).
    pub(super) fn next_to(
        &self,
        expr: &'a Expr<'a>,
        other: &Expr<'_>,
        other_value: &EvalValue<'_>,
        subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let (row, expr) = self.behind(expr).unwrap_or((*self, expr));
        row.given_next_to(expr, other, other_value, subq)
    }

    fn given_next_to(
        &self,
        expr: &'a Expr<'a>,
        other: &Expr<'_>,
        other_value: &EvalValue<'_>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if !is_choice(expr) {
            return match convert::is_plain_number(other_value) {
                true => self.read_number(expr, &mut subq),
                false => self.value(expr, subq),
            };
        }
        let mut value = self.beside(expr, other_value, subq.as_deref_mut())?;
        // NULLIF compares its date as text. A TIME branch of a DATETIME
        // choice must therefore include the date before it is formatted.
        if is_typed_as_text(other)
            && matches!(value, EvalValue::Time(_))
            && let common @ CommonType::DateTime { .. } = self.common_type(expr, &mut subq)?
        {
            value = common.convert(value);
        }
        if matches!(other_value, EvalValue::Date(_))
            && matches!(value, EvalValue::DateTime(_))
            && dates::have_no_time(expr, other)
            && matches!(self.common_type(expr, &mut subq)?, CommonType::Text(_))
        {
            convert::cut_time(&mut value, self.ctx, expr.span)?;
        }
        Ok(value)
    }

    /// The branch that `expr`, an `IF` or `CASE`, gives for this row.
    pub(super) fn chosen(
        &self,
        expr: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<Option<&'a Expr<'a>>, SqlError> {
        let (operand, when_clauses, else_expr) = match &expr.kind {
            ExprKind::Case {
                operand,
                when_clauses,
                else_expr,
            } => (operand.as_deref(), when_clauses, else_expr.as_deref()),
            ExprKind::FuncCall { args, .. } => {
                let [condition, then, otherwise] = args.as_slice() else {
                    return Ok(None);
                };
                let value = self.number(condition, subq)?;
                let is_true = branch_truth(&value, self.ctx, condition.span)?.is_true();
                return Ok(Some(if is_true { then } else { otherwise }));
            }
            _ => return Ok(None),
        };
        let Some(operand) = operand else {
            for (condition, then) in when_clauses {
                let truth = if can_be_json(condition) {
                    let value = self.number(condition, subq.as_deref_mut())?;
                    branch_truth(&value, self.ctx, condition.span)?
                } else {
                    eval_bool_with_upsert(
                        condition,
                        self.scope,
                        self.src,
                        self.aliases,
                        self.ctx,
                        self.params,
                        self.context,
                        self.upsert,
                        subq.as_deref_mut(),
                    )?
                };
                if truth.is_true() {
                    return Ok(Some(then));
                }
            }
            return Ok(else_expr);
        };
        let mut compared = Compared::new(self, operand);
        for (when, then) in when_clauses {
            let (value, item) = match compared.number_first(when, &mut subq)? {
                Some((item, number)) => (number.into(), item.into()),
                None => {
                    let value = compared.operand(&mut subq)?.clone();
                    if matches!(value.value, EvalValue::Null) {
                        return Ok(else_expr);
                    }
                    compared.beside(value, when, &mut subq)?
                }
            };
            if matches!(value.value, EvalValue::Null) {
                return Ok(else_expr);
            }
            let mut collation = |e| {
                operand_collation(
                    e,
                    self.scope,
                    self.aliases,
                    self.ctx,
                    self.params,
                    &mut subq,
                )
            };
            let (of_operand, of_item) = (collation(operand)?, collation(when)?);
            let [operand, when] = [operand, when].map(|expr| named(expr, self.aliases));
            let (mut value, mut item) = together((operand, value), (when, item));
            if self.ctx.config.functions.strict_writes()
                && matches!(value, EvalValue::Time(_))
                && matches!(item, EvalValue::Date(_))
            {
                listed::as_text(&mut item);
            }
            // Not even a column reads a number as a date here.
            if is_temporal(&value) && is_number_beside(when, &item, operand) {
                value = convert::temporal_number(&value);
            }
            if is_temporal(&item) && is_number_beside(operand, &value, when) {
                item = convert::temporal_number(&item);
            }
            let resolved = resolve_binary_collation(of_operand, of_item, Some(when.span))?;
            // As in a list, this is for a statement that only reads and has no parameter here.
            let as_texts = || {
                !self.ctx.config.functions.strict_writes()
                    && !listed::has_parameter([operand, when].into_iter())
            };
            // A string compares with a date or time as with its text, if its type is one of
            // strings: a date can come as its text.
            let is_of_strings = || {
                let subq = subq.as_deref();
                let col = operand_type(operand, self.scope, self.ctx, self.params, subq);
                listed::is_string_type(col)
            };
            if convert::is_string(&value) && is_temporal(&item) && as_texts() && is_of_strings() {
                listed::as_column_text(&mut item, || {
                    let subq = subq.as_deref();
                    exact_time::fraction_digits(
                        when,
                        self.scope,
                        self.aliases,
                        self.ctx,
                        self.params,
                        subq,
                    )
                });
            }
            // And only a string that is just a time is read as one.
            if matches!(value, EvalValue::Time(_))
                && convert::is_string(&item)
                && !listed::is_only_a_time(&item)
                // A datetime string is not just its time of day, even in a
                // strict write. A bound parameter, however, is typed as TIME.
                && (as_texts()
                    || self.ctx.config.functions.strict_writes()
                        && !listed::has_parameter([operand, when].into_iter())
                        && convert::text_next_to_temporal(&item).is_some_and(|s|
                            convert::compared_moment(&s).is_some_and(|m| m.has_time && !m.truncated)))
            {
                listed::as_text(&mut value);
            }
            // `CASE y WHEN 1` does not read the constant as a year.
            convert::beside(operand, false, &mut value, &item);
            convert::beside(when, false, &mut item, &value);
            if compare_eval_values_collated(
                &value,
                &item,
                BinaryOp::Eq,
                resolved.collation,
                self.ctx,
                when.span,
            )?
            .is_true()
            {
                return Ok(Some(then));
            }
        }
        Ok(else_expr)
    }

    /// The value of an `IF` or `CASE`.
    pub(super) fn choice(
        &self,
        expr: &'a Expr<'a>,
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        let Some(chosen) = self.chosen(expr, subq.as_deref_mut())? else {
            return Ok(EvalValue::Null);
        };
        let value = self.value(chosen, subq.as_deref_mut())?;
        self.as_result_of(expr, value, chosen, &mut subq)
    }

    /// The `value` of the branch `chosen` as that of `expr`, an `IF` or `CASE`.
    fn as_result_of(
        &self,
        expr: &Expr<'_>,
        value: EvalValue<'a>,
        chosen: &Expr<'_>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        as_result_type(
            value,
            chosen,
            branches(expr).into_iter(),
            Digits::OfBranch,
            self.scope,
            self.aliases,
            self.ctx,
            self.params,
            subq,
        )
    }
}

/// Whether an expression gives the value of one of its branches as it is.
pub(super) fn is_choice(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Case { .. } => true,
        ExprKind::FuncCall { name, args } => name.eq_ignore_ascii_case("IF") && args.len() == 3,
        _ => false,
    }
}

fn is_extremum(name: &str) -> bool {
    name.eq_ignore_ascii_case("GREATEST") || name.eq_ignore_ascii_case("LEAST")
}

/// Whether an expression is a `GREATEST` or `LEAST`.
pub(super) fn is_extremum_call(expr: &Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::FuncCall { name, .. } if is_extremum(name))
}

/// Whether an expression gives the value of an argument, as a `DATETIME` if others have that type.
pub(super) fn passes_a_date_on(expr: &Expr<'_>) -> bool {
    let ExprKind::FuncCall { name, args } = &expr.kind else {
        return false;
    };
    let names = ["COALESCE", "IFNULL", "NULLIF"];
    !args.is_empty() && names.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// Whether what an expression gives can depend on what it is compared with.
pub(super) fn is_read_by_use(expr: &Expr<'_>) -> bool {
    is_choice(expr) || matches!(&expr.kind, ExprKind::FuncCall { name, .. } if is_extremum(name))
}

pub(super) fn is_nullif(expr: &Expr<'_>) -> bool {
    value_of_nullif(expr).is_some()
}

pub(super) fn has_nullif_branch(expr: &Expr<'_>) -> bool {
    is_choice(expr) && branches(expr).into_iter().any(is_nullif)
}

/// Whether MySQL types what `expr` gives as a string although it can be a date or time: a `NULLIF`
/// and the `MIN` or `MAX` of one.
pub(super) fn is_typed_as_text(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate {
            func: AggFunc::Min | AggFunc::Max,
            args,
            ..
        } => args.iter().any(is_nullif),
        _ => is_nullif(expr),
    }
}

/// The first argument of a `NULLIF`.
fn value_of_nullif<'e>(expr: &'e Expr<'e>) -> Option<&'e Expr<'e>> {
    match &expr.kind {
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("NULLIF") => args.first(),
        _ => None,
    }
}

/// The branches of an `IF` or `CASE`.
pub(super) fn branches<'x, 'e>(expr: &'x Expr<'e>) -> Vec<&'x Expr<'e>> {
    match &expr.kind {
        ExprKind::Case {
            when_clauses,
            else_expr,
            ..
        } => when_clauses
            .iter()
            .map(|(_, then)| then)
            .chain(else_expr.as_deref())
            .collect(),
        ExprKind::FuncCall { args, .. } => args.iter().skip(1).collect(),
        _ => Vec::new(),
    }
}

/// Whether an expression gives another number than its value spells, and another date.
pub(super) fn depends_on_use(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> bool {
    if let ExprKind::UnaryPos(value) = &expr.kind {
        return depends_on_use(value, scope, outer, ctx, params);
    }
    if let Some(value) = value_of_nullif(expr) {
        return depends_on_use(value, scope, outer, ctx, params);
    }
    if let ExprKind::FuncCall { name, args } = &expr.kind
        && is_extremum(name)
    {
        let types = arg_types(args, scope, None, None, outer, None, ctx, params, 0);
        return types.map_or(true, |types| functions::compare::is_of_dates(name, &types));
    }
    if let ExprKind::FuncCall { args, .. } = &expr.kind
        && passes_a_date_on(expr)
    {
        let types = arg_types(args, scope, None, None, outer, None, ctx, params, 0);
        return types.map_or(true, |types| {
            let has = |is: fn(ColumnType) -> bool| types.iter().any(|t| is(t.col));
            let is_other = |t| is_temporal_type(t) && t != ColumnType::Date;
            has(is_other)
                && (has(|t| t == ColumnType::Date)
                    || (args.iter()).any(|arg| depends_on_use(arg, scope, outer, ctx, params)))
        });
    }
    if !is_choice(expr) {
        return false;
    }
    let mut first = None;
    branches(expr).into_iter().any(|branch| {
        if is_untyped_null_expr(branch, params) {
            return false;
        }
        if is_nullif(branch)
            || super::functions::is_number_literal(branch)
            || depends_on_use(branch, scope, outer, ctx, params)
        {
            return true;
        }
        let Ok((branch_type, _)) =
            infer_expr_type(branch, scope, None, outer, None, ctx, params, 0)
        else {
            return true;
        };
        let differs = *first.get_or_insert(branch_type) != branch_type;
        matches!(
            branch_type,
            ColumnType::Enum | ColumnType::Set | ColumnType::Bit(_)
        ) || differs && first.is_some_and(is_temporal_type)
            || differs && is_temporal_type(branch_type)
    })
}

/// Whether an expression gives something else than its value next to `other`: see [`Row::beside`].
pub(super) fn is_read_beside(
    expr: &Expr<'_>,
    other: &Expr<'_>,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> bool {
    if !is_choice(expr) {
        return depends_on_use(expr, scope, outer, ctx, params);
    }
    let type_of = |e| infer_expr_type(e, scope, None, outer, None, ctx, params, 0);
    let Ok((other_type, _)) = type_of(other) else {
        return true;
    };
    let has_date = |t| {
        matches!(
            t,
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
        )
    };
    let is_other_kind =
        has_date(other_type) && !type_of(expr).is_ok_and(|(own_type, _)| has_date(own_type));
    is_other_kind || depends_on_use(expr, scope, outer, ctx, params)
}
