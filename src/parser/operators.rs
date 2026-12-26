//! The operator levels of MySQL between `OR` and a primary that `parser.rs` does not parse
//! itself, row constructors, and literal forms.
//!
//! Operators without their own AST node become `FuncCall` nodes whose names a user cannot type
//! (see `exec::operators`). Row comparisons are rewritten into comparisons of their columns.

use std::borrow::Cow;

use super::{Parser, to_legacy_charset};
use crate::ast::{BinaryOp, Expr, ExprKind, JoinClause, TableRef};
use crate::catalog::legacy_charset;
use crate::charset::Narrow;
use crate::error::{ErrorCategory, Span, SqlError};
use crate::lexer::{Lexer, TokenKind};

fn cover(a: Span, b: Span) -> Span {
    Span::new(a.start, b.end, a.line, a.column)
}

/// The text that the bytes of a hexadecimal or bit literal are in `charset`.
fn text_in(charset: &str, bytes: &[u8]) -> Result<String, SqlError> {
    if charset.eq_ignore_ascii_case("latin1") {
        return Narrow::Latin1.decode(bytes);
    }
    if charset.eq_ignore_ascii_case("ascii") {
        let held = |&b: &u8| if b.is_ascii() { char::from(b) } else { '?' };
        return Ok(bytes.iter().map(held).collect());
    }
    let charset = match charset.eq_ignore_ascii_case("utf8") {
        true => "utf8mb3".to_owned(),
        false => charset.to_ascii_lowercase(),
    };
    let valid = std::str::from_utf8(bytes);
    let end = match valid {
        Ok(text) if charset == "utf8mb4" => return Ok(text.to_owned()),
        Ok(text) => match text.char_indices().find(|(_, c)| c.len_utf8() > 3) {
            Some((at, _)) => at,
            None => return Ok(text.to_owned()),
        },
        Err(error) => error.valid_up_to(),
    };
    let bad: String = (bytes[end..].iter().take(3))
        .map(|b| format!("{b:02X}"))
        .collect();
    Err(SqlError::invalid_utf8_string(format!(
        "Invalid {charset} character string: '{bad}'"
    )))
}

fn call<'a>(name: &'static str, args: Vec<Expr<'a>>, span: Span) -> Expr<'a> {
    Expr {
        kind: ExprKind::FuncCall {
            name: Cow::Borrowed(name),
            args,
        },
        span,
    }
}

fn binary<'a>(op: BinaryOp, left: Expr<'a>, right: Expr<'a>, span: Span) -> Expr<'a> {
    Expr {
        kind: ExprKind::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        },
        span,
    }
}

/// The columns of a row constructor.
fn row_items<'e, 'a>(expr: &'e Expr<'a>) -> Option<&'e [Expr<'a>]> {
    match &expr.kind {
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("ROW") && args.len() > 1 => {
            Some(args)
        }
        _ => None,
    }
}

fn column_count(expr: &Expr<'_>) -> usize {
    row_items(expr).map_or(1, <[Expr<'_>]>::len)
}

/// Both sides must be rows of the same width.
fn check_width(left: &Expr<'_>, right: &Expr<'_>) -> Result<(), SqlError> {
    let n = column_count(left);
    if column_count(right) == n {
        Ok(())
    } else {
        Err(SqlError::subquery_operand_columns(n, Some(right.span)))
    }
}

/// Joins terms with `AND` or `OR` into a balanced tree.
fn join_terms<'a>(op: BinaryOp, mut terms: Vec<Expr<'a>>) -> Expr<'a> {
    while terms.len() > 1 {
        let mut rest = std::mem::take(&mut terms).into_iter();
        while let Some(left) = rest.next() {
            terms.push(match rest.next() {
                Some(right) => {
                    let span = cover(left.span, right.span);
                    binary(op, left, right, span)
                }
                None => left,
            });
        }
    }
    terms.pop().expect("a comparison has at least one term")
}

/// The columns of two rows of the same shape side by side. A row inside a row compares as if its
/// columns stood in the outer one.
fn pair_columns<'a>(
    left: Expr<'a>,
    right: Expr<'a>,
) -> Result<Vec<(Expr<'a>, Expr<'a>)>, SqlError> {
    let mut pairs = Vec::new();
    let mut rest = vec![(left, right)];
    while let Some((left, right)) = rest.pop() {
        check_width(&left, &right)?;
        if row_items(&left).is_none() {
            pairs.push((left, right));
            continue;
        }
        let (ExprKind::FuncCall { args: left, .. }, ExprKind::FuncCall { args: right, .. }) =
            (left.kind, right.kind)
        else {
            unreachable!("both sides are rows");
        };
        rest.extend(left.into_iter().zip(right).rev());
    }
    Ok(pairs)
}

fn computed_date_constant(mut expr: &Expr<'_>) -> bool {
    loop {
        match &expr.kind {
            ExprKind::DateAddSub { base, amount, .. }
                if matches!(
                    amount.kind,
                    ExprKind::IntLit(_) | ExprKind::DecLit(_) | ExprKind::StrLit(_)
                ) =>
            {
                expr = base
            }
            ExprKind::FuncCall { name, args }
                if args.len() == 1
                    && (name.eq_ignore_ascii_case("DATE")
                        || name.eq_ignore_ascii_case("TIMESTAMP")) =>
            {
                expr = &args[0]
            }
            ExprKind::FuncCall { name, .. } => {
                return matches!(name.as_ref(), "DATE LITERAL" | "TIMESTAMP LITERAL");
            }
            ExprKind::StrLit(_) | ExprKind::IntLit(_) => return true,
            _ => return false,
        }
    }
}

/// Row ordering and membership keep calendar dates beside TIME columns.
/// Only scalar comparisons (including expanded row equality) drop the date.
fn keep_row_dates<'a>(pairs: &mut [(Expr<'a>, Expr<'a>)]) {
    for (left, right) in pairs {
        for operand in [left, right] {
            if matches!(&operand.kind, ExprKind::DateAddSub { .. })
                || matches!(&operand.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("DATE") || name.eq_ignore_ascii_case("TIMESTAMP"))
            {
                if !computed_date_constant(operand) {
                    continue;
                }
                let inner = std::mem::replace(&mut operand.kind, ExprKind::NullLit);
                operand.kind = ExprKind::FuncCall {
                    name: "ROW TEMPORAL".into(),
                    args: vec![Expr {
                        kind: inner,
                        span: operand.span,
                    }],
                };
            } else if let ExprKind::FuncCall { name, .. } = &mut operand.kind {
                *name = match name.as_ref() {
                    "DATE LITERAL" => "ROW DATE LITERAL".into(),
                    "TIMESTAMP LITERAL" => "ROW TIMESTAMP LITERAL".into(),
                    _ => continue,
                };
            }
        }
    }
}

/// How many levels [`compare_rows`] adds above the columns.
fn comparison_height(op: BinaryOp, columns: usize) -> usize {
    match op {
        _ if columns < 2 => 0,
        BinaryOp::Eq | BinaryOp::NullSafeEq | BinaryOp::Neq => columns.ilog2() as usize + 1,
        _ => 2 * columns,
    }
}

/// `left op right` of the rows, or the single values, whose columns are `pairs`.
fn compare_rows<'a>(op: BinaryOp, pairs: Vec<(Expr<'a>, Expr<'a>)>, span: Span) -> Expr<'a> {
    match op {
        BinaryOp::Eq | BinaryOp::NullSafeEq | BinaryOp::Neq => {
            let join = if op == BinaryOp::Neq {
                BinaryOp::Or
            } else {
                BinaryOp::And
            };
            let terms = pairs
                .into_iter()
                .map(|(l, r)| binary(op, l, r, span))
                .collect();
            join_terms(join, terms)
        }
        _ => {
            // `(a, b) < (x, y)` is `a < x OR (a = x AND b < y)`. The extra `a <= x` changes
            // no result and gives the index planner a range on the first column.
            let strict = match op {
                BinaryOp::LtEq => BinaryOp::Lt,
                BinaryOp::GtEq => BinaryOp::Gt,
                other => other,
            };
            let bound = match strict {
                BinaryOp::Lt => BinaryOp::LtEq,
                _ => BinaryOp::GtEq,
            };
            let first = pairs
                .first()
                .filter(|(l, _)| pairs.len() > 1 && matches!(l.kind, ExprKind::Column { .. }))
                .cloned();
            let mut rest = pairs.into_iter().rev();
            let (l, r) = rest.next().expect("a comparison has a column");
            let mut out = binary(op, l, r, span);
            for (l, r) in rest {
                let head = binary(strict, l.clone(), r.clone(), span);
                let equal = binary(BinaryOp::Eq, l, r, span);
                out = binary(
                    BinaryOp::Or,
                    head,
                    binary(BinaryOp::And, equal, out, span),
                    span,
                );
            }
            if let Some((l, r)) = first {
                out = binary(BinaryOp::And, binary(bound, l, r, span), out, span);
            }
            out
        }
    }
}

/// Whether `text` is a value of the temporal type `kind`.
fn is_temporal(kind: &str, text: &str) -> bool {
    match kind {
        "DATE" => crate::types::parse_date_str(text).is_ok(),
        "TIME" => crate::types::parse_time_str(text).is_ok(),
        _ => crate::types::parse_datetime_str(text).is_ok(),
    }
}

impl<'a> Parser<'a> {
    /// `AND` and `&&` bind alike.
    pub(super) fn consume_and(&mut self) -> Result<bool, SqlError> {
        if matches!(self.current.kind, TokenKind::AndAnd) {
            self.advance()?;
            return Ok(true);
        }
        self.consume_kw("AND")
    }

    pub(super) fn is_or(&self) -> bool {
        self.is_kw("OR")
            || (matches!(self.current.kind, TokenKind::PipePipe) && !self.pipes_as_concat)
    }

    pub(super) fn parse_xor(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_and()?;
        self.parse_xor_tail(lhs)
    }

    pub(super) fn parse_xor_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        while self.is_kw("XOR") {
            self.advance()?;
            let height = self.height;
            let rhs = self.parse_and()?;
            self.grow(height.max(self.height))?;
            let span = cover(lhs.span, rhs.span);
            lhs = call("XOR", vec![lhs, rhs], span);
        }
        Ok(lhs)
    }

    /// One left-associative level of bit operators.
    fn parse_bit_level(
        &mut self,
        mut lhs: Expr<'a>,
        op: fn(&TokenKind<'a>) -> Option<&'static str>,
        operand: fn(&mut Self) -> Result<Expr<'a>, SqlError>,
    ) -> Result<Expr<'a>, SqlError> {
        while let Some(name) = op(&self.current.kind) {
            self.advance()?;
            let height = self.height;
            let rhs = operand(self)?;
            self.grow(height.max(self.height))?;
            let span = cover(lhs.span, rhs.span);
            lhs = call(name, vec![lhs, rhs], span);
        }
        Ok(lhs)
    }

    pub(super) fn parse_bit_or(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_bit_and()?;
        self.parse_bit_or_tail(lhs)
    }

    pub(super) fn parse_bit_or_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        self.parse_bit_level(
            lhs,
            |t| matches!(t, TokenKind::Pipe).then_some("|"),
            Self::parse_bit_and,
        )
    }

    fn parse_bit_and(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_shift()?;
        self.parse_bit_and_tail(lhs)
    }

    pub(super) fn parse_bit_and_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        self.parse_bit_level(
            lhs,
            |t| matches!(t, TokenKind::Amp).then_some("&"),
            Self::parse_shift,
        )
    }

    fn parse_shift(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_additive()?;
        self.parse_shift_tail(lhs)
    }

    pub(super) fn parse_shift_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        self.parse_bit_level(
            lhs,
            |t| match t {
                TokenKind::Shl => Some("<<"),
                TokenKind::Shr => Some(">>"),
                _ => None,
            },
            Self::parse_additive,
        )
    }

    /// The operand of `*`, `/` and `%`: a chain of `^`.
    pub(super) fn parse_factor(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_unary()?;
        let lhs = self.parse_concat_tail(lhs)?;
        self.parse_bit_xor_tail(lhs)
    }

    pub(super) fn parse_bit_xor_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        self.parse_bit_level(
            lhs,
            |t| matches!(t, TokenKind::Caret).then_some("^"),
            |p| {
                let operand = p.parse_unary()?;
                p.parse_concat_tail(operand)
            },
        )
    }

    /// `||` under `PIPES_AS_CONCAT`, which binds tighter than every binary operator.
    pub(super) fn parse_concat_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        if !self.pipes_as_concat || !matches!(self.current.kind, TokenKind::PipePipe) {
            return Ok(lhs);
        }
        let start = lhs.span;
        let mut end = lhs.span;
        let mut tallest = self.height;
        let mut args = vec![lhs];
        while matches!(self.current.kind, TokenKind::PipePipe) {
            self.advance()?;
            let rhs = self.parse_unary()?;
            tallest = tallest.max(self.height);
            end = rhs.span;
            args.push(rhs);
        }
        self.grow(tallest)?;
        let span = cover(start, end);
        self.concat_chains.push((span.start, span.end));
        Ok(call("CONCAT", args, span))
    }

    /// `!x` and `~x`.
    pub(super) fn parse_unary_not_or_invert(&mut self) -> Result<Expr<'a>, SqlError> {
        let op = self.advance()?;
        self.enter_nesting(op.span)?;
        let operand = self.parse_unary();
        self.leave_nesting();
        let operand = operand?;
        self.grow(self.height)?;
        let span = cover(op.span, operand.span);
        Ok(if matches!(op.kind, TokenKind::Bang) {
            Expr {
                kind: ExprKind::Not(Box::new(operand)),
                span,
            }
        } else {
            call("~", vec![operand], span)
        })
    }

    /// `(a, b, ...)`, after `first` and before the closing parenthesis.
    pub(super) fn parse_row_tail(
        &mut self,
        first: Expr<'a>,
        open: Span,
    ) -> Result<Expr<'a>, SqlError> {
        if !matches!(self.current.kind, TokenKind::Comma) {
            return Ok(first);
        }
        let mut tallest = self.height;
        let mut items = vec![first];
        self.enter_nesting(open)?;
        while matches!(self.current.kind, TokenKind::Comma) {
            self.advance()?;
            items.push(self.parse_expr()?);
            tallest = tallest.max(self.height);
        }
        self.leave_nesting();
        self.grow(tallest)?;
        let span = cover(open, items.last().expect("a row has items").span);
        Ok(call("ROW", items, span))
    }

    /// A comparison operator between two operands, which may be rows.
    pub(super) fn comparison(
        &mut self,
        op: BinaryOp,
        lhs: Expr<'a>,
        rhs: Expr<'a>,
        height: usize,
    ) -> Result<Expr<'a>, SqlError> {
        let span = cover(lhs.span, rhs.span);
        let mut pairs = pair_columns(lhs, rhs)?;
        if pairs.len() > 1 && !matches!(op, BinaryOp::Eq | BinaryOp::Neq | BinaryOp::NullSafeEq) {
            keep_row_dates(&mut pairs);
        }
        self.grow(height + comparison_height(op, pairs.len()))?;
        Ok(compare_rows(op, pairs, span))
    }

    /// `(a, b) IN ((1, 2), (3, 4))` as comparisons.
    pub(super) fn row_in_list(
        &mut self,
        lhs: Expr<'a>,
        list: Vec<Expr<'a>>,
        negated: bool,
        span: Span,
        height: usize,
    ) -> Result<Expr<'a>, SqlError> {
        // `a IN (1, 3) AND (...)` changes no result and lets an index on `a` find the rows.
        let narrow = row_items(&lhs)
            .and_then(|items| items.first())
            .filter(|first| matches!(first.kind, ExprKind::Column { .. }) && !negated)
            .and_then(|first| {
                let firsts = list
                    .iter()
                    .map(|item| {
                        let value = row_items(item)?.first()?;
                        // Scalar IN can discard the date before the row test.
                        if let ExprKind::FuncCall { name, .. } = &value.kind
                            && matches!(name.as_ref(), "DATE LITERAL" | "TIMESTAMP LITERAL")
                        {
                            return None;
                        }
                        Some(value.clone())
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(Expr {
                    kind: ExprKind::InList {
                        expr: Box::new(first.clone()),
                        list: firsts,
                        negated: false,
                    },
                    span,
                })
            });
        let items = list.len().max(1).ilog2() as usize;
        let mut columns = 0;
        let terms = list
            .into_iter()
            .map(|item| {
                let mut pairs = pair_columns(lhs.clone(), item)?;
                keep_row_dates(&mut pairs);
                columns = pairs.len();
                Ok(compare_rows(BinaryOp::Eq, pairs, span))
            })
            .collect::<Result<_, SqlError>>()?;
        self.grow(height + comparison_height(BinaryOp::Eq, columns) + items + 2)?;
        let mut out = join_terms(BinaryOp::Or, terms);
        if let Some(narrow) = narrow {
            out = binary(BinaryOp::And, narrow, out, span);
        }
        if negated {
            out = Expr {
                kind: ExprKind::Not(Box::new(out)),
                span,
            };
        }
        out.span = span;
        Ok(out)
    }

    /// `[NOT] TRUE | FALSE | UNKNOWN` or `NULL` after `IS`.
    pub(super) fn parse_is(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        let negated = self.consume_kw("NOT")?;
        let end = self.current.span;
        let test = if self.consume_kw("TRUE")? {
            Some("IS TRUE")
        } else if self.consume_kw("FALSE")? {
            Some("IS FALSE")
        } else if self.consume_kw("UNKNOWN")? {
            None
        } else {
            self.expect_kw("NULL")?;
            None
        };
        self.grow(self.height)?;
        let span = cover(lhs.span, end);
        Ok(match test {
            None => Expr {
                kind: ExprKind::IsNull {
                    expr: Box::new(lhs),
                    negated,
                },
                span,
            },
            Some(name) if negated => {
                self.grow(self.height)?;
                Expr {
                    kind: ExprKind::Not(Box::new(call(name, vec![lhs], span))),
                    span,
                }
            }
            Some(name) => call(name, vec![lhs], span),
        })
    }

    /// `DATE '...'`, `TIME '...'` and `TIMESTAMP '...'`.
    pub(super) fn parse_temporal_literal(&mut self) -> Result<Option<Expr<'a>>, SqlError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let (name, kind): (&'static str, &str) = if word.eq_ignore_ascii_case("DATE") {
            ("DATE LITERAL", "DATE")
        } else if word.eq_ignore_ascii_case("TIME") {
            ("TIME LITERAL", "TIME")
        } else if word.eq_ignore_ascii_case("TIMESTAMP") {
            ("TIMESTAMP LITERAL", "DATETIME")
        } else {
            return Ok(None);
        };
        if !matches!(self.peek()?.kind, TokenKind::StrLit(_)) {
            return Ok(None);
        }
        let start = self.advance()?.span;
        let token = self.advance()?;
        let TokenKind::StrLit(text) = token.kind else {
            unreachable!("peeked a string literal");
        };
        if !is_temporal(kind, &text) {
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                1525,
                "HY000",
                format!("Incorrect {kind} value: '{text}'"),
                Some(token.span),
            ));
        }
        let arg = Expr {
            kind: ExprKind::StrLit(text),
            span: token.span,
        };
        Ok(Some(call(name, vec![arg], cover(start, token.span))))
    }

    /// `{d '2024-01-02'}`, `{t '10:11:12'}`, `{ts '2024-01-02 10:11:12'}`, `{fn NOW()}`. As in MySQL,
    /// any other name, and a string that is no such value, just stand for the expression.
    #[inline(never)]
    pub(super) fn parse_odbc_escape(&mut self) -> Result<Expr<'a>, SqlError> {
        let open = self.advance()?.span;
        self.enter_nesting(open)?;
        let name = self.parse_ident()?;
        let inner = self.parse_expr();
        self.leave_nesting();
        let inner = inner?;
        let close = self.expect_kind("'}'", |k| matches!(k, TokenKind::RBrace))?;
        let (literal, kind) = match name.name.to_ascii_lowercase().as_str() {
            "d" => ("DATE LITERAL", "DATE"),
            "t" => ("TIME LITERAL", "TIME"),
            "ts" => ("TIMESTAMP LITERAL", "DATETIME"),
            _ => return Ok(inner),
        };
        if !matches!(&inner.kind, ExprKind::StrLit(text) if is_temporal(kind, text)) {
            return Ok(inner);
        }
        self.grow(self.height)?;
        Ok(call(literal, vec![inner], cover(open, close.span)))
    }

    /// `{oj t LEFT JOIN u ON ...}`.
    pub(super) fn parse_odbc_join(
        &mut self,
    ) -> Result<(TableRef<'a>, Vec<JoinClause<'a>>), SqlError> {
        let open = self.advance()?.span;
        if !self.consume_kw("OJ")? {
            return Err(self.unexpected_token("OJ"));
        }
        self.enter_nesting(open)?;
        let tables = self.parse_from_table_and_joins();
        self.leave_nesting();
        let tables = tables?;
        self.expect_kind("'}'", |k| matches!(k, TokenKind::RBrace))?;
        Ok(tables)
    }

    /// Character set introducers and `N'...'`.
    pub(super) fn parse_introduced_literal(&mut self) -> Result<Option<Expr<'a>>, SqlError> {
        let TokenKind::Word(word) = self.current.kind else {
            return Ok(None);
        };
        let national = word.eq_ignore_ascii_case("N");
        let binary = word.eq_ignore_ascii_case("_binary");
        let introducer = binary
            || ["_utf8mb4", "_utf8mb3", "_utf8", "_latin1", "_ascii"]
                .iter()
                .any(|name| word.eq_ignore_ascii_case(name));
        if !national && !introducer {
            return Ok(None);
        }
        let end = self.current.span.end;
        let next = self.peek()?;
        let follows = match next.kind {
            // `N'...'` is one word only without a space.
            TokenKind::StrLit(_) => !national || next.span.start == end,
            TokenKind::HexLit(_) | TokenKind::BitLit(_) => introducer,
            _ => false,
        };
        if !follows {
            return Ok(None);
        }
        let next_is_text = matches!(next.kind, TokenKind::StrLit(_));
        let start = self.advance()?.span;
        let token = self.advance()?;
        let literal = match token.kind {
            TokenKind::StrLit(text) => Expr {
                kind: ExprKind::StrLit(text),
                span: token.span,
            },
            TokenKind::HexLit(bytes) | TokenKind::BitLit(bytes) => {
                if binary {
                    return Ok(Some(Expr {
                        kind: ExprKind::HexLit(bytes),
                        span: token.span,
                    }));
                }
                Expr {
                    kind: ExprKind::StrLit(Cow::Owned(text_in(&word[1..], &bytes)?)),
                    span: token.span,
                }
            }
            _ => unreachable!("peeked a literal"),
        };
        let literal = if next_is_text {
            self.join_adjacent_strings(literal)?
        } else {
            // Its column has the name that was written, not the text.
            let expr = Box::new(literal);
            let kind = ExprKind::ConvertUsing {
                expr,
                charset_binary: false,
            };
            Expr {
                kind,
                span: token.span,
            }
        };
        let span = cover(start, literal.span);
        // Only a collation tells the character set of the literal from that of the connection.
        let is_legacy = !word.eq_ignore_ascii_case("_utf8")
            && word.strip_prefix('_').and_then(legacy_charset).is_some();
        if is_legacy && self.is_kw("COLLATE") {
            let kind = to_legacy_charset(literal, Cow::Borrowed(&word[1..]), start);
            return Ok(Some(Expr { kind, span }));
        }
        Ok(Some(if binary {
            Expr {
                kind: ExprKind::UnaryBinary(Box::new(literal)),
                span,
            }
        } else {
            Expr { span, ..literal }
        }))
    }

    /// `'a' 'b'` is `'ab'`. The column keeps the first piece as its name.
    pub(super) fn join_adjacent_strings(
        &mut self,
        literal: Expr<'a>,
    ) -> Result<Expr<'a>, SqlError> {
        if !matches!(self.current.kind, TokenKind::StrLit(_)) {
            return Ok(literal);
        }
        let ExprKind::StrLit(first) = literal.kind else {
            return Ok(literal);
        };
        let mut text = first.clone().into_owned();
        let mut end = literal.span;
        while matches!(self.current.kind, TokenKind::StrLit(_)) {
            let token = self.advance()?;
            if let TokenKind::StrLit(piece) = token.kind {
                text.push_str(&piece);
            }
            end = token.span;
        }
        let span = cover(literal.span, end);
        self.joined_literal = Some((span.end, first));
        Ok(Expr {
            kind: ExprKind::StrLit(Cow::Owned(text)),
            span,
        })
    }

    /// The text to store for the source between `start` and `end`. Stored SQL is read back with
    /// `ANSI_QUOTES` and `PIPES_AS_CONCAT` off, so what depends on them is written out. As in MySQL,
    /// a `WEEK(d)` keeps the mode that it has now.
    pub(super) fn stored_text(&self, start: usize, end: usize) -> Cow<'a, str> {
        let source: &'a str = self.lexer.source();
        let text = source.get(start..end).unwrap_or("");
        let mode = self.week_format.unwrap_or(0);
        let weeks: Vec<_> = (self.weeks.iter())
            .filter(|at| (start..end).contains(at))
            .map(|at| (at - start, 0, format!(", {mode}")))
            .collect();
        if !self.lexer.ansi_quotes() && !self.pipes_as_concat && weeks.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut lexer = Lexer::new(text, self.lexer.no_backslash_escapes())
            .with_ansi_quotes(self.lexer.ansi_quotes());
        // (position, length replaced, replacement), applied from the end.
        let mut edits: Vec<(usize, usize, String)> = weeks;
        for &(from, to) in &self.concat_chains {
            if from >= start && to <= end {
                edits.push((from - start, 0, "concat(".to_owned()));
                edits.push((to - start, 0, ")".to_owned()));
            }
        }
        while let Ok(token) = lexer.next_token() {
            let (from, len) = (token.span.start, token.span.end - token.span.start);
            match token.kind {
                TokenKind::Eof => break,
                TokenKind::PipePipe if self.pipes_as_concat => {
                    edits.push((from, len, ",".to_owned()));
                }
                TokenKind::QuotedIdent(name) if text[from..].starts_with('"') => {
                    edits.push((from, len, format!("`{}`", name.replace('`', "``"))));
                }
                _ => {}
            }
        }
        if edits.is_empty() {
            return Cow::Borrowed(text);
        }
        // Where an insertion and a replacement share a position, the insertion goes first.
        edits.sort_by_key(|&(from, len, _)| (from, len));
        let mut out = String::with_capacity(text.len() + 16);
        let mut copied = 0;
        for (from, len, with) in edits {
            out.push_str(&text[copied..from]);
            out.push_str(&with);
            copied = from + len;
        }
        out.push_str(&text[copied..]);
        Cow::Owned(out)
    }
}
