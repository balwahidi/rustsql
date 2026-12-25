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
            let mut value = self.value(expr, subq.as_deref_mut())?;
            if what_for == Use::Read {
                value = self.first_date(expr, value, &mut subq)?;
            } else if exact_time::is_time(&value) {
                value = exact_time::number(value, self.fraction_digits(expr, &subq));
            }
            return Ok(convert::operand_number(expr, value));
        }
        let Some(chosen) = self.chosen(expr, subq.as_deref_mut())? else {
            return Ok(EvalValue::Null);
        };
        let value = self.number_for(what_for, chosen, subq.as_deref_mut())?;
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

    /// What `expr`, which has this `value`, is next to a number: the `DATE` without the time of day
    /// that the type of a `COALESCE`, `IFNULL` or `NULLIF` gives it.
    pub(super) fn first_date(
        &self,
        expr: &'a Expr<'a>,
        value: EvalValue<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if !matches!(value, EvalValue::DateTime(_)) || !passes_a_date_on(expr) {
            return Ok(value);
        }
        let given = match &expr.kind {
            _ if expr_has_user_var_assign(expr) => &[],
            ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("NULLIF") => &args[..1],
            ExprKind::FuncCall { args, .. } => &args[..],
            _ => &[],
        };
        for arg in given {
            match self.number_for(Use::Read, arg, subq.as_deref_mut())? {
                EvalValue::Null => {}
                date @ EvalValue::Date(_) => return Ok(date),
                _ => break,
            }
        }
        Ok(value)
    }

    /// The values of the operands of a comparison, see [`Self::first_date`].
    pub(super) fn first_dates(
        &self,
        (left, l): (&'a Expr<'a>, EvalValue<'a>),
        (right, r): (&'a Expr<'a>, EvalValue<'a>),
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<(EvalValue<'a>, EvalValue<'a>), SqlError> {
        Ok(match (&l, &r) {
            (EvalValue::DateTime(_), number) if convert::is_plain_number(number) => {
                (self.first_date(left, l, subq)?, r)
            }
            (number, EvalValue::DateTime(_)) if convert::is_plain_number(number) => {
                (l, self.first_date(right, r, subq)?)
            }
            _ => (l, r),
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
        functions::compare::number_of_dates(&mut functions::Call {
            name,
            args,
            span: expr.span,
            scope: self.scope,
            src: self.src,
            aliases: self.aliases,
            ctx: self.ctx,
            params: self.params,
            context: self.context,
            upsert: self.upsert,
            subq: subq.as_deref_mut(),
            compiled: None,
            memory: None,
        })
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
                CastType::Decimal { .. } | CastType::Double | CastType::Signed | CastType::Unsigned
            ),
            _ => false,
        };
        if reads_number && let Some(number) = self.number_of_dates(operand, &mut subq)? {
            return Ok(number);
        }
        if reads_number && !is_choice(operand) {
            let value = self.value(operand, subq.as_deref_mut())?;
            return match &expr.kind {
                // Whole numbers are read with the time.
                ExprKind::Cast {
                    target: CastType::Signed | CastType::Unsigned,
                    ..
                } => Ok(value),
                _ => self.first_date(operand, value, &mut subq),
            };
        }
        let is_number = is_choice(operand)
            && match &expr.kind {
                ExprKind::UnaryNeg(_) => true,
                ExprKind::Cast { target, .. } => match target {
                    CastType::Decimal { .. } | CastType::Double => true,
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
        let mut values = [const { EvalValue::Null }; N];
        if !operands.iter().any(|e| is_read_by_use(e)) {
            for (value, expr) in values.iter_mut().zip(operands) {
                *value = self.value(expr, subq.as_deref_mut())?;
            }
            return self.beside_numbers(operands, values, subq);
        }
        let is_deferred = |e: &Expr<'_>| is_read_by_use(e) && !expr_has_user_var_assign(e);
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
        let numbers = known().any(|(_, v)| convert::is_plain_number(v))
            && known().all(|(_, v)| convert::is_plain_number(v) || matches!(v, EvalValue::Null));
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

    /// These `values`, with those of [`Self::first_date`] if all others are numbers.
    fn beside_numbers<const N: usize>(
        &self,
        operands: [&'a Expr<'a>; N],
        mut values: [EvalValue<'a>; N],
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<[EvalValue<'a>; N], SqlError> {
        let has_date = |(expr, value): (&&Expr<'_>, &EvalValue<'_>)| {
            matches!(value, EvalValue::DateTime(_)) && passes_a_date_on(expr)
        };
        if !operands.iter().zip(&values).any(has_date) {
            return Ok(values);
        }
        let mut others = (operands.iter().zip(&values)).filter(|&operand| !has_date(operand));
        if others.all(|(_, v)| convert::is_plain_number(v) || matches!(v, EvalValue::Null)) {
            for (value, expr) in values.iter_mut().zip(operands) {
                let known = std::mem::replace(value, EvalValue::Null);
                *value = self.first_date(expr, known, subq)?;
            }
        }
        Ok(values)
    }

    /// The value of an operand that can depend on its use, next to a number.
    fn read_number(
        &self,
        expr: &'a Expr<'a>,
        subq: &mut Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if is_choice(expr) {
            return self.number_for(Use::Read, expr, subq.as_deref_mut());
        }
        if let Some(number) = self.number_of_dates(expr, subq)? {
            return Ok(number);
        }
        let value = self.value(expr, subq.as_deref_mut())?;
        self.first_date(expr, value, subq)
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
            return self.value(expr, subq);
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
        let value = self.value(chosen, subq)?;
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
    ) -> Result<(EvalValue<'a>, EvalValue<'a>), SqlError> {
        // What the other operand is decides how a choice is read.
        if is_read_by_use(left) && !is_read_by_use(right) && !expr_has_user_var_assign(left) {
            let r = self.value(right, subq.as_deref_mut())?;
            return Ok((self.next_to(left, right, &r, subq)?, r));
        }
        let l = self.value(left, subq.as_deref_mut())?;
        let r = if is_read_by_use(right) {
            self.next_to(right, left, &l, subq)?
        } else {
            self.value(right, subq)?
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
        mut subq: Subqueries<'_, '_, '_>,
    ) -> Result<EvalValue<'a>, SqlError> {
        if !is_choice(expr) {
            return match convert::is_plain_number(other_value) {
                true => self.read_number(expr, &mut subq),
                false => self.value(expr, subq),
            };
        }
        let mut value = self.beside(expr, other_value, subq.as_deref_mut())?;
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
        // A choice is read anew next to each value that it is compared with.
        let is_read_beside = is_choice(operand);
        let value = self.value(operand, subq.as_deref_mut())?;
        if matches!(value, EvalValue::Null) {
            return Ok(else_expr);
        }
        for (when, then) in when_clauses {
            let (mut value, mut item) = if is_read_beside {
                self.both(operand, when, subq.as_deref_mut())?
            } else {
                let item = self.value(when, subq.as_deref_mut())?;
                (value.clone(), item)
            };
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
            (value, item) = self.first_dates((operand, value), (when, item), &mut subq)?;
            // Not even a column reads a number as a date here.
            if convert::is_plain_number(&item) && is_temporal(&value) {
                value = convert::temporal_number(&value);
            }
            if convert::is_plain_number(&value) && is_temporal(&item) {
                item = convert::temporal_number(&item);
            }
            let resolved = resolve_binary_collation(of_operand, of_item, Some(when.span))?;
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
        as_result_type(
            value,
            chosen,
            branches(expr).into_iter(),
            Digits::OfBranch,
            self.scope,
            self.aliases,
            self.ctx,
            self.params,
            &mut subq,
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

/// The first argument of a `NULLIF`.
fn value_of_nullif<'e>(expr: &'e Expr<'e>) -> Option<&'e Expr<'e>> {
    match &expr.kind {
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("NULLIF") => args.first(),
        _ => None,
    }
}

/// The branches of an `IF` or `CASE`.
fn branches<'x, 'e>(expr: &'x Expr<'e>) -> Vec<&'x Expr<'e>> {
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
    if let ExprKind::FuncCall { name, args } = &expr.kind
        && name.eq_ignore_ascii_case("NULLIF")
        && let Some(value) = args.first()
    {
        return depends_on_use(value, scope, outer, ctx, params);
    }
    if let ExprKind::FuncCall { name, args } = &expr.kind
        && is_extremum(name)
    {
        let types = arg_types(args, scope, None, outer, None, ctx, params, 0);
        return types.map_or(true, |types| functions::compare::is_of_dates(name, &types));
    }
    if let ExprKind::FuncCall { args, .. } = &expr.kind
        && passes_a_date_on(expr)
    {
        let types = arg_types(args, scope, None, outer, None, ctx, params, 0);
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
        if super::functions::is_number_literal(branch)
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
