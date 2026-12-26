//! Constants that are compared with a column.
//!
//! MySQL converts them to the type of the column once, before it reads rows. So a constant that
//! does not fit is reported once, and also if no row is compared with it.

use std::cell::OnceCell;

use super::scan::expr_any;
use super::*;

/// Where the expressions of a clause find their columns.
#[derive(Clone, Copy)]
pub(super) struct Constants<'c> {
    pub(super) scope: Option<&'c QueryScope>,
    pub(super) outer: Option<&'c OuterScope<'c>>,
    pub(super) ctx: EvalCtx<'c>,
    pub(super) params: &'c [Value],
    pub(super) context: &'c str,
}

impl Constants<'_> {
    /// Converts the constants that `expr` itself, not a part of it, compares with a column.
    pub(super) fn convert(&self, expr: &Expr<'_>) -> Result<(), SqlError> {
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::And | BinaryOp::Or,
                ..
            } => self.fold(expr),
            ExprKind::Binary {
                op:
                    BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::NullSafeEq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq,
                left,
                right,
            } => {
                self.beside(left, &[right], expr.span, true)?;
                self.beside(right, &[left], expr.span, true)
            }
            // NULLIF converts a constant beside a date column before a strict
            // write reads rows, even in a branch that is never chosen.
            ExprKind::FuncCall { args, .. }
                if self.ctx.config.functions.strict_writes()
                    && choices::is_nullif(expr)
                    && args.len() == 2 =>
            {
                for (column, constant) in [(&args[0], &args[1]), (&args[1], &args[0])] {
                    if self.column(column).is_some_and(|(ty, _)| {
                        matches!(
                            ty,
                            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                        )
                    }) {
                        self.beside(column, &[constant], expr.span, true)?;
                    }
                }
                Ok(())
            }
            ExprKind::InSubquery { expr: x, query, .. }
            | ExprKind::QuantifiedSubquery { expr: x, query, .. } => match selected(query) {
                Some(constant) => self.beside(x, &[constant], expr.span, true),
                None => Ok(()),
            },
            // With one item it is `=`.
            ExprKind::InList { expr: x, list, .. } if list.len() == 1 => {
                self.beside(x, &[&list[0]], expr.span, true)?;
                self.beside(&list[0], &[x], expr.span, true)
            }
            ExprKind::InList { expr: x, list, .. } => {
                let items: Vec<&Expr<'_>> = list.iter().collect();
                // A constant list beside a date, or a text choice compared
                // with a date in its list, reads string literals as dates.
                if self.ctx.config.functions.strict_writes()
                    && (choices::is_choice(x) || list.iter().all(is_constant))
                    && let Some(column) = std::iter::once(x.as_ref()).chain(list.iter()).find(|e| {
                        self.column(e).is_some_and(|(ty, _)| {
                            matches!(
                                ty,
                                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                            )
                        })
                    })
                {
                    for item in &items {
                        if matches!(item.kind, ExprKind::StrLit(_)) {
                            self.beside(column, &[item], expr.span, false)?;
                        }
                    }
                }
                if !matches!(x.kind, ExprKind::Column { .. }) || !are_of_one_kind(&items) {
                    return Ok(());
                }
                self.beside(x, &items, expr.span, false)
            }
            ExprKind::Between {
                expr: x,
                low,
                high,
                negated: false,
            } if matches!(low.kind, ExprKind::StrLit(_) | ExprKind::HexLit(_))
                && low.kind == high.kind =>
            {
                self.beside(x, &[low], expr.span, true)
            }
            ExprKind::Between {
                expr: x, low, high, ..
            } => self.bounds(x, [low, high], expr.span),
            _ => Ok(()),
        }
    }

    /// A constant DATETIME list in a conjunction is converted even when another
    /// filter rejects every row. Do not descend into unevaluated IF branches.
    fn check_list(&self, expr: &Expr<'_>) -> Result<(), SqlError> {
        let ExprKind::InList {
            expr: target, list, ..
        } = &expr.kind
        else {
            return Ok(());
        };
        if list.len() <= 1
            || self.ctx.config.functions.is_folded_away(expr.span)
            || !list
                .iter()
                .all(|e| matches!(e.kind, ExprKind::Placeholder(_)) || is_constant(e))
        {
            return Ok(());
        }
        let Some((col, name)) = self.column(target) else {
            return Ok(());
        };
        let ty = match col {
            ColumnType::Timestamp => "TIMESTAMP",
            ColumnType::DateTime => "DATETIME",
            _ => return Ok(()),
        };
        for item in list {
            if let ExprKind::Placeholder(i) = item.kind
                && matches!(self.params.get(i), Some(Value::Text(_)))
            {
                self.convert_one(
                    Kind::Moment("datetime", ty),
                    &name,
                    item,
                    expr.span,
                    false,
                    true,
                )?;
            }
        }
        Ok(())
    }

    fn is_condition(&self) -> bool {
        matches!(self.context, "where clause" | "on clause")
    }

    /// Evaluates the constant operands of an `AND` or `OR` that rows are selected by. One that
    /// decides the result keeps the constants in the other operand from being converted.
    fn fold(&self, expr: &Expr<'_>) -> Result<(), SqlError> {
        let ExprKind::Binary { op, left, right } = &expr.kind else {
            return Ok(());
        };
        if !self.is_condition() {
            return Ok(());
        }
        for (constant, other) in [(left, right), (right, left)] {
            if !expr_is_deterministic_const(constant) {
                continue;
            }
            let decides = match self.truth(constant)? {
                TriBool::True => *op == BinaryOp::Or,
                TriBool::False | TriBool::Unknown => *op == BinaryOp::And,
            };
            if decides {
                self.ctx.config.functions.fold_away(other.span);
                break;
            }
        }
        if *op == BinaryOp::And
            && self.ctx.config.functions.strict_writes()
            && !self.params.is_empty()
        {
            self.check_list(left)?;
            self.check_list(right)?;
        }
        Ok(())
    }

    /// Evaluates a condition that is the same for every row, and reports what is wrong with it.
    pub(super) fn truth(&self, constant: &Expr<'_>) -> Result<TriBool, SqlError> {
        let functions = &self.ctx.config.functions;
        let known = functions.warning_count();
        let source = EvalSource::None;
        let (ctx, params) = (self.ctx, self.params);
        let truth = eval_bool_inner(constant, None, source, None, ctx, params, self.context)?;
        functions.note_warnings(constant.span, known);
        Ok(truth)
    }

    /// Check predicates eligible for an index range, not a range used
    /// as a value inside a CASE or another function.
    pub(super) fn write_ranges(&self, predicate: &Expr<'_>) -> Result<(), SqlError> {
        match &passed_on(predicate).kind {
            ExprKind::Binary {
                op: BinaryOp::And | BinaryOp::Or,
                left,
                right,
            } => {
                self.write_ranges(left)?;
                self.write_ranges(right)
            }
            ExprKind::Not(inner) => self.write_ranges(inner),
            ExprKind::Binary {
                op: BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq,
                left,
                right,
            } => {
                self.check_order(left, right, predicate.span)?;
                self.check_order(right, left, predicate.span)
            }
            ExprKind::Between {
                expr, low, high, ..
            } => self.check_range(expr, [low, high], predicate.span, true),
            _ => Ok(()),
        }
    }

    // MySQL may replace these expressions with indexed generated columns.
    // Their native type then changes how the other operand is converted.
    fn check_order(&self, expr: &Expr<'_>, bound: &Expr<'_>, span: Span) -> Result<(), SqlError> {
        let bound = passed_on(bound);
        match &passed_on(expr).kind {
            ExprKind::FuncCall { name, args }
                if (name.eq_ignore_ascii_case("IFNULL")
                    || name.eq_ignore_ascii_case("COALESCE"))
                    && matches!(bound.kind, ExprKind::Placeholder(i) if matches!(self.params.get(i), Some(Value::Time(_))))
                    && args.iter().any(|arg| {
                        matches!(self.column(passed_on(arg)), Some((ColumnType::Date, _)))
                    })
                    && args.iter().any(|arg| {
                        matches!(
                            self.column(passed_on(arg)),
                            Some((ColumnType::DateTime | ColumnType::Timestamp, _))
                        )
                    }) =>
            {
                Err(SqlError::unsupported(
                    "Ambiguous TIME bound for a date choice; bind a complete DATETIME",
                    Some(span),
                ))
            }
            ExprKind::Cast {
                target: CastType::Time(_),
                expr,
            } if self.column(passed_on(expr)).is_some()
                && matches!(&bound.kind, ExprKind::StrLit(text) if ambiguous_time_text(text)) =>
            {
                Err(SqlError::unsupported(
                    "Ambiguous string beside a TIME cast; compare with a typed TIME value",
                    Some(span),
                ))
            }
            _ => Ok(()),
        }
    }

    fn check_range(
        &self,
        x: &Expr<'_>,
        bounds: [&Expr<'_>; 2],
        span: Span,
        direct: bool,
    ) -> Result<(), SqlError> {
        let calendar = |e: &Expr<'_>| {
            self.column(e).is_some_and(|(ty, _)| {
                ty == ColumnType::DateTime || direct && ty == ColumnType::Date
            })
        };
        let bound = |e: &Expr<'_>| match e.kind {
            ExprKind::Placeholder(i) => self.params.get(i),
            _ => None,
        };
        let [low, high] = bounds.map(passed_on);
        let clock = |e| matches!(bound(e), Some(Value::Time(_)));
        let dated = |e: &Expr<'_>| {
            calendar(e)
                || direct
                    && (bound(e).is_some_and(|v| !matches!(v, Value::Null))
                        || matches!(e.kind, ExprKind::StrLit(_))
                        || listed::is_date_constant(e) && !matches!(e.kind, ExprKind::NullLit))
        };
        // A TIME parameter supplies no calendar date. MySQL's range scan and
        // row comparison disagree on either bound, even for the same rows.
        if self.ctx.dml_target_db.is_some()
            && self.is_condition()
            && calendar(passed_on(x))
            && (clock(low) && dated(high) || direct && clock(high) && dated(low))
        {
            return Err(SqlError::unsupported(
                "Ambiguous TIME bound in date write range; bind a complete DATETIME",
                Some(span),
            ));
        }
        Ok(())
    }

    /// `x BETWEEN low AND high`: strings next to a date are compared one by one.
    fn bounds(&self, x: &Expr<'_>, bounds: [&Expr<'_>; 2], span: Span) -> Result<(), SqlError> {
        self.check_range(x, bounds, span, false)?;
        let target = if self.ctx.config.functions.strict_writes() {
            passed_on(x)
        } else {
            x
        };
        let Some((col_type, _)) = self.column(target) else {
            return Ok(());
        };
        let is_text = |e: &Expr<'_>| matches!(e.kind, ExprKind::StrLit(_));
        let converts = match col_type {
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
                !bounds.into_iter().all(is_text)
            }
            ColumnType::Time => true,
            _ => false,
        };
        if converts && bounds.into_iter().all(|bound| is_constant(bound)) {
            self.beside(x, &bounds, span, false)?;
        } else if self.ctx.config.functions.strict_writes()
            && matches!(
                col_type,
                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
            )
        {
            // A numeric literal is checked before a write even when the
            // opposite bound is a parameter or a column.
            for bound in bounds {
                if matches!(
                    bound.kind,
                    ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::UnaryNeg(_)
                ) {
                    self.beside(x, &[bound], span, false)?;
                }
            }
        }
        Ok(())
    }

    /// Converts `constants` to the type of `column`, if that is a column. `is_single` tells that a
    /// string that is no date is an error.
    fn beside(
        &self,
        column: &Expr<'_>,
        constants: &[&Expr<'_>],
        span: Span,
        is_single: bool,
    ) -> Result<(), SqlError> {
        if !constants.iter().all(|constant| is_constant(constant)) {
            return Ok(());
        }
        let is_date = |(col_type, _): &(ColumnType, String)| {
            matches!(
                col_type,
                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
            )
        };
        // A date column after a plus sign, or selected by a subquery, is still read as one.
        let found = self
            .column(column)
            .or_else(|| self.column(passed_on(column)).filter(is_date));
        let Some((col_type, name)) = found else {
            // Other values are read when a row is compared, but no more than once.
            for constant in constants {
                if let ExprKind::StrLit(text) = &constant.kind
                    && text.parse::<f64>().is_err()
                {
                    self.beside_result(column, text, span)?;
                    self.ctx.config.functions.note_constant(span, text, false);
                }
            }
            return Ok(());
        };
        let kind = match col_type {
            ColumnType::Date => Kind::Moment("date", "DATE"),
            ColumnType::DateTime => Kind::Moment("datetime", "DATETIME"),
            ColumnType::Timestamp => Kind::Moment("datetime", "TIMESTAMP"),
            ColumnType::Time => Kind::Time,
            ColumnType::Decimal { .. } if is_single => Kind::Number("DECIMAL"),
            ColumnType::Year => Kind::Year,
            col if col.is_number() => Kind::Number("DOUBLE"),
            ColumnType::Bit(_) if !is_single => Kind::Number("DOUBLE"),
            ColumnType::Bit(_) => Kind::Later,
            _ => return Ok(()),
        };
        for constant in constants {
            // A list and a `BIGINT` column are looked at before it is known what rows are read.
            let is_early =
                !is_single || matches!(col_type, ColumnType::BigInt | ColumnType::BigIntUnsigned);
            self.convert_one(kind, &name, constant, span, is_single, is_early)?;
        }
        Ok(())
    }

    /// Fails if `text` is no date but is compared with what an expression gives as one.
    fn beside_result(&self, expr: &Expr<'_>, text: &str, span: Span) -> Result<(), SqlError> {
        let (ctx, params) = (self.ctx, self.params);
        // A column of a derived table is not looked at here: its type does not tell whether it
        // is a `NULLIF`, which is compared as a text.
        let is_computed = matches!(
            expr.kind,
            ExprKind::FuncCall { .. }
                | ExprKind::Cast { .. }
                | ExprKind::DateAddSub { .. }
                | ExprKind::UnaryPos(_)
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Aggregate { .. }
                | ExprKind::Window { .. }
        );
        if !is_computed || is_nullif_value(expr) || convert::compared_moment(text).is_some() {
            return Ok(());
        }
        let inferred = infer_expr_type(expr, self.scope, None, self.outer, None, ctx, params, 0);
        let (name, type_name) = match inferred {
            Ok((ColumnType::Date, _)) => ("date", "DATE"),
            Ok((ColumnType::DateTime | ColumnType::Timestamp, _)) => ("datetime", "DATETIME"),
            _ => return Ok(()),
        };
        let functions = &ctx.config.functions;
        if !functions.strict_writes() {
            return Err(wrong_value(type_name, text, span));
        }
        if functions.note_constant(span, text, true) {
            functions.warn(1292, format!("Truncated incorrect {name} value: '{text}'"));
        }
        functions.check_failure(span)
    }

    #[allow(clippy::too_many_arguments)] // the operands and what is known of them
    fn convert_one(
        &self,
        kind: Kind,
        column: &str,
        constant: &Expr<'_>,
        span: Span,
        is_single: bool,
        is_early: bool,
    ) -> Result<(), SqlError> {
        let functions = &self.ctx.config.functions;
        let is_number = matches!(
            constant.kind,
            ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::BoolLit(_)
        );
        if is_number && matches!(kind, Kind::Number(_) | Kind::Year | Kind::Later) {
            return Ok(());
        }
        let Some(value) = self.value(constant) else {
            return Ok(());
        };
        let text = match kind {
            Kind::Moment(..) => convert::numeric_text(&value),
            _ => convert::string_of(&value),
        };
        let shown = match &text {
            Some(text) => text.to_string(),
            None if matches!(value, EvalValue::Bytes(_)) => return Ok(()),
            None => eval_value_to_string(&value),
        };
        // Whether this was reported before a row is read, and what is wrong with it.
        let problem = match (kind, &text) {
            (Kind::Moment(name, type_name), Some(text)) => {
                let parsed = convert::compared_moment(text);
                if parsed.is_none() && is_single && !functions.strict_writes() {
                    return Err(wrong_value(type_name, text, span));
                }
                parsed.is_none_or(|m| m.truncated).then_some(name)
            }
            (Kind::Moment(name, type_name), None) => {
                convert::is_wrong_for_column(&value, type_name == "TIMESTAMP").then_some(name)
            }
            (Kind::Time, Some(text)) => {
                (!text.is_empty() && parse_time_str(text).is_err()).then_some("time")
            }
            (Kind::Time, None) => {
                let number = convert::double(&value);
                let fits = |n: f64| convert::time_of_number(n).is_some();
                (convert::is_plain_number(&value) && !number.is_none_or(fits)).then_some("time")
            }
            (Kind::Number(_) | Kind::Year | Kind::Later, None) => None,
            (Kind::Number(_) | Kind::Year | Kind::Later, Some(text)) => {
                let prefix = convert::number_prefix(text);
                let is_wrong = match kind {
                    Kind::Year => prefix.digits.is_empty() && prefix.rest,
                    Kind::Number("DECIMAL") => prefix.digits.is_empty() || prefix.rest,
                    _ => prefix.rest,
                };
                if !is_wrong {
                    return Ok(());
                }
                // Functions are not evaluated yet, and other clauses wait for a row.
                let is_literal = matches!(
                    constant.kind,
                    ExprKind::StrLit(_) | ExprKind::ScalarSubquery(_)
                );
                let now = (self.is_condition() || is_early)
                    && is_literal
                    && !matches!(kind, Kind::Later)
                    && !functions.is_folded_away(span);
                if functions.note_constant(span, text, now) && now {
                    let name = match kind {
                        Kind::Number(name) => name,
                        _ => "DOUBLE",
                    };
                    functions.warn(1292, format!("Truncated incorrect {name} value: '{text}'"));
                }
                return functions.check_failure(constant.span);
            }
        };
        if let Some(name) = problem
            && functions.note_constant(span, &shown, true)
        {
            let message =
                format!("Incorrect {name} value: '{shown}' for column '{column}' at row 1");
            functions.warn(1292, message);
        }
        functions.check_failure(constant.span)
    }

    /// The value of a constant. What is wrong with its parts is reported when a row needs it.
    fn value(&self, constant: &Expr<'_>) -> Option<EvalValue<'static>> {
        let functions = &self.ctx.config.functions;
        let known = functions.warning_count();
        let constant = selected_constant(constant).unwrap_or(constant);
        let (ctx, params) = (self.ctx, self.params);
        let source = EvalSource::None;
        let value = eval_expr_inner(constant, None, source, None, ctx, params, self.context);
        functions.truncate_warnings(known);
        match functions.check_failure(constant.span).and(value) {
            Ok(EvalValue::Null) | Err(_) => None,
            Ok(value) => Some(value.into_owned()),
        }
    }

    /// The type and the name of a stored column, which may be one of an enclosing query.
    fn column(&self, expr: &Expr<'_>) -> Option<(ColumnType, String)> {
        let ExprKind::Column {
            schema,
            table,
            column,
        } = &expr.kind
        else {
            return None;
        };
        let resolved = self.scope.and_then(|scope| {
            let (table_idx, column_idx, _) = scope
                .resolve_column(schema.as_deref(), table.as_ref(), column, self.context)
                .ok()?;
            let table = &scope.tables[table_idx];
            Some((
                table.schema.columns[column_idx].col_type,
                table.is_user_table(),
            ))
        });
        let (col_type, _) = resolved.filter(|(_, is_stored)| *is_stored).or_else(|| {
            let (schema, table) = (schema.as_deref(), table.as_ref());
            let outer = self.outer.filter(|_| resolved.is_none())?;
            outer
                .resolve_column_type(schema, table, column, self.context)
                .ok()?
        })?;
        Some((col_type, column.name.to_string()))
    }
}

/// Whether an expression is what a `NULLIF` gives, moved by an interval or not.
fn is_nullif_value(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::UnaryPos(operand) => is_nullif_value(operand),
        ExprKind::DateAddSub { base, .. } => is_nullif_value(base),
        _ => choices::is_typed_as_text(expr),
    }
}

/// Whether an expression gives a `YEAR` by its type: `YEAR()`, also after a plus sign, as the
/// `MIN` or `MAX` of it or selected by a subquery.
pub(super) fn is_year_function(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::FuncCall { name, .. } => name.eq_ignore_ascii_case("YEAR"),
        ExprKind::UnaryPos(operand) => is_year_function(operand),
        ExprKind::Aggregate {
            func: AggFunc::Min | AggFunc::Max,
            args,
            ..
        } => args.first().is_some_and(is_year_function),
        _ => selected_constant(expr).is_some_and(is_year_function),
    }
}

// The date parser also accepts colons. Only a one- or two-digit hour
// is unambiguous here: MySQL can compare longer hours lexically unless
// it substitutes a functional index and reads the string as TIME.
fn ambiguous_time_text(text: &str) -> bool {
    if let Some((hour, _)) = text.split_once(':')
        && convert::time_of_text(text).is_some()
    {
        let hour = hour.strip_prefix('-').unwrap_or(hour);
        return hour.len() > 2 || !hour.bytes().all(|b| b.is_ascii_digit());
    }
    convert::parse_moment(text).is_some_and(|m| !m.truncated)
}

/// What a plus sign or a subquery without tables passes on.
fn passed_on<'e>(expr: &'e Expr<'e>) -> &'e Expr<'e> {
    match &expr.kind {
        ExprKind::UnaryPos(operand) => passed_on(operand),
        _ => selected_constant(expr).map_or(expr, passed_on),
    }
}

/// The error for a constant that a `SELECT` cannot compare with a date.
pub(super) fn wrong_value(type_name: &str, text: &str, span: Span) -> SqlError {
    let message = format!("Incorrect {type_name} value: '{text}'");
    SqlError::new(ErrorCategory::TypeError, 1525, "HY000", message, Some(span))
}

/// Evaluates the condition of a statement if it is the same for every row, so that what is wrong
/// with it is reported also if there is none.
pub(super) fn evaluate_condition(
    condition: &Expr<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    let is_plain = matches!(
        condition.kind,
        ExprKind::IntLit(_) | ExprKind::BoolLit(_) | ExprKind::NullLit
    );
    if context != "where clause" || is_plain || !expr_is_deterministic_const(condition) {
        return Ok(());
    }
    let conditions = Conditions {
        scope: None,
        aliases: None,
        ctx,
        params,
        context,
    };
    let known = ctx.config.functions.warning_count();
    conditions.are_met(condition, EvalSource::None, None)?;
    ctx.config.functions.note_warnings(condition.span, known);
    Ok(())
}

/// What a constant is converted to.
#[derive(Clone, Copy)]
enum Kind {
    /// A `DATE` or a `DATETIME`.
    Moment(&'static str, &'static str),
    Time,
    Number(&'static str),
    /// Reads the start of a string.
    Year,
    /// A number that is only read when a row is compared.
    Later,
}

fn is_number_literal(expr: &Expr<'_>) -> bool {
    let number = match &expr.kind {
        ExprKind::UnaryNeg(inner) => &inner.kind,
        kind => kind,
    };
    matches!(
        number,
        ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::BoolLit(_)
    )
}

/// Whether the constants are all strings or all numbers. Others are compared one by one.
fn are_of_one_kind(constants: &[&Expr<'_>]) -> bool {
    let is_text = |e: &&Expr<'_>| {
        matches!(
            e.kind,
            ExprKind::StrLit(_) | ExprKind::HexLit(_) | ExprKind::BitLit(_)
        )
    };
    let is_number = |e: &&Expr<'_>| is_number_literal(e);
    let others = |e: &&&Expr<'_>| !matches!(e.kind, ExprKind::NullLit);
    let values = || constants.iter().filter(others).copied();
    values().all(|e| is_text(&e)) || values().all(|e| is_number(&e))
}

/// The expression that a subquery without tables selects.
pub(super) fn selected_constant<'e>(expr: &'e Expr<'e>) -> Option<&'e Expr<'e>> {
    match &expr.kind {
        ExprKind::ScalarSubquery(query) => selected(query),
        _ => None,
    }
}

pub(super) fn selected<'q, 'e>(query: &'q QueryBody<'e>) -> Option<&'q Expr<'e>> {
    let QueryBody::Select(select) = query else {
        return None;
    };
    let is_plain = select.from.is_none()
        && select.where_clause.is_none()
        && select.having.is_none()
        && select.limit.is_none();
    match &select.projection[..] {
        [SelectProjectionItem::Expr { expr, .. }] if is_plain => Some(expr),
        _ => None,
    }
}

/// A constant next to a date or time column that has fewer digits after the point, as MySQL reads it
/// before it compares: a number, and next to a `TIME` also a string, is rounded to the digits of the
/// column. `None` if it is compared as it is, like parameters and `TIME '...'`.
pub(super) fn rounded(
    column: ColumnType,
    fsp: impl FnOnce() -> u8,
    constant: &Expr<'_>,
    value: &EvalValue<'_>,
) -> Option<EvalValue<'static>> {
    if !convert::has_digits_to_round(column, value)
        || !is_constant(constant)
        || matches!(&constant.kind, ExprKind::FuncCall { name,.. } if matches!(name.as_ref(), "ROW DATE LITERAL" | "ROW TIMESTAMP LITERAL" | "ROW TEMPORAL"))
    {
        return None;
    }
    convert::rounded(column, fsp(), value)
}

/// The items of an `IN` list with what they have in common. That is found out once and not again for
/// each item, or a list of twice the length would take four times as long.
pub(super) struct InItems<'e> {
    pub(super) items: &'e [Expr<'e>],
    is_converted: OnceCell<bool>,
    is_converted_beside: OnceCell<bool>,
    are_numbers: OnceCell<bool>,
    are_alike: OnceCell<bool>,
    has_column: OnceCell<bool>,
    are_constant_numbers: OnceCell<bool>,
    /// Whether strings and times compare as in a list of two or more that is only read and has no
    /// parameter.
    pub(super) as_texts: bool,
    /// Whether everything is compared as dates and times, see [`listed::compares_as_moments`].
    pub(super) as_moments: bool,
}

impl<'e> InItems<'e> {
    pub(super) const fn new(items: &'e [Expr<'e>]) -> Self {
        Self {
            items,
            is_converted: OnceCell::new(),
            is_converted_beside: OnceCell::new(),
            are_numbers: OnceCell::new(),
            are_alike: OnceCell::new(),
            has_column: OnceCell::new(),
            are_constant_numbers: OnceCell::new(),
            as_texts: false,
            as_moments: false,
        }
    }

    /// Whether the list is converted to the type of a column as a whole.
    pub(super) fn is_converted(&self) -> bool {
        *self.is_converted.get_or_init(|| {
            self.items.len() == 1 || are_of_one_kind(&self.items.iter().collect::<Vec<_>>())
        })
    }

    /// Whether a date or time column reads the list as values of its type, which it does not with a
    /// list of constants of which one is no such value.
    pub(super) fn is_converted_beside(&self, column: ColumnType) -> bool {
        if !matches!(
            column,
            ColumnType::Time | ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
        ) {
            return true;
        }
        *self.is_converted_beside.get_or_init(|| {
            self.items.len() == 1
                || !self.items.iter().all(is_constant)
                || self.is_converted()
                    && (self.items.iter()).all(|item| convert::is_literal_of(column, item))
        })
    }

    /// [`Self::is_converted_beside`] for a value of the column.
    pub(super) fn is_converted_beside_value(&self, stored: &EvalValue<'_>) -> bool {
        match stored {
            EvalValue::Time(_) => self.is_converted_beside(ColumnType::Time),
            EvalValue::Date(_) => self.is_converted_beside(ColumnType::Date),
            EvalValue::DateTime(_) => self.is_converted_beside(ColumnType::DateTime),
            _ => true,
        }
    }

    /// Whether all are numbers, which become dates next to a `DATE` column.
    pub(super) fn are_numbers(&self) -> bool {
        *self.are_numbers.get_or_init(|| {
            (self.items.iter())
                .all(|item| matches!(item.kind, ExprKind::IntLit(_) | ExprKind::DecLit(_)))
        })
    }

    /// Whether all are numbers written in the statement or `NULL`.
    pub(super) fn are_constant_numbers(&self) -> bool {
        *self.are_constant_numbers.get_or_init(|| {
            (self.items.iter())
                .all(|item| matches!(item.kind, ExprKind::NullLit) || is_number_literal(item))
        })
    }

    /// Whether a column that has the value `stored` reads `item` as a value of its type.
    pub(super) fn is_of_type_of(&self, stored: &EvalValue<'_>, item: &Expr<'_>) -> bool {
        let column = match stored {
            EvalValue::Time(_) => ColumnType::Time,
            EvalValue::Date(_) => ColumnType::Date,
            _ => ColumnType::DateTime,
        };
        convert::is_literal_of(column, item)
    }

    pub(super) fn has_parameter(&self) -> bool {
        (self.items.iter()).any(|item| matches!(item.kind, ExprKind::Placeholder(_)))
    }

    pub(super) fn has_number(&self) -> bool {
        (self.items.iter())
            .any(|item| matches!(item.kind, ExprKind::IntLit(_) | ExprKind::DecLit(_)))
    }

    /// Whether all but `NULL` are expressions of the same kind. A hexadecimal literal is a string.
    pub(super) fn are_alike(&self) -> bool {
        *self.are_alike.get_or_init(|| {
            let is_string = |item: &Expr<'_>| {
                matches!(
                    item.kind,
                    ExprKind::StrLit(_) | ExprKind::HexLit(_) | ExprKind::BitLit(_)
                )
            };
            let mut items =
                (self.items.iter()).filter(|item| !matches!(item.kind, ExprKind::NullLit));
            let Some(first) = items.next() else {
                return true;
            };
            items.all(|item| {
                std::mem::discriminant(&item.kind) == std::mem::discriminant(&first.kind)
                    || is_string(item) && is_string(first)
            })
        })
    }

    pub(super) fn has_column(&self) -> bool {
        *self
            .has_column
            .get_or_init(|| self.items.iter().any(expr_has_any_column))
    }
}

/// Next to a number, a date or time is the number that its digits spell, unless it is that of a
/// column, which reads the number as a date.
pub(super) fn result_as_number(
    (expr, value): (&Expr<'_>, &mut EvalValue<'_>),
    (other, number): (&Expr<'_>, &EvalValue<'_>),
) {
    if matches!(
        value,
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_)
    ) && !matches!(number, EvalValue::Year(_))
        && choices::is_number_beside(other, number, expr)
        && !matches!(
            selected_constant(expr).unwrap_or(expr).kind,
            ExprKind::Column { .. }
        )
    {
        *value = convert::temporal_number(value);
    }
}

/// Whether an expression is a subquery whose result is a constant.
pub(super) fn is_constant_result(expr: &Expr<'_>) -> bool {
    matches!(&expr.kind, ExprKind::ScalarSubquery(query) if is_constant_query(query))
}

/// Whether a query reads no table and selects only constants.
pub(super) fn is_constant_query(query: &QueryBody<'_>) -> bool {
    match query {
        QueryBody::Select(select) => select.from.is_none()
            && select.projection.iter().all(
                |item| matches!(item, SelectProjectionItem::Expr { expr, .. } if is_constant(expr)),
            ),
        QueryBody::Union(chain) => {
            is_constant_query(&chain.first)
                && chain
                    .branches
                    .iter()
                    .all(|branch| is_constant_query(&branch.body))
        }
    }
}

/// Whether the value of an expression is the same for every row. Parameters are not constants
/// here: they take the type of what they are compared with.
pub(super) fn is_constant(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::StrLit(_) => return true,
        ExprKind::Column { .. } => return false,
        ExprKind::ScalarSubquery(_) => {
            return selected_constant(expr).is_some_and(is_constant);
        }
        _ => {}
    }
    !expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Column { .. }
                | ExprKind::Placeholder(_)
                | ExprKind::UserVar(_)
                | ExprKind::SysVar { .. }
                | ExprKind::AssignUserVar { .. }
                | ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::Window { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
                | ExprKind::DefaultVal
                | ExprKind::SelectRef(_)
                | ExprKind::MatchAgainst { .. }
        ) || matches!(kind, ExprKind::FuncCall { name, args }
            if functions::is_volatile(name.as_ref(), args.len()))
    })
}
