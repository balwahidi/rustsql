//! Functions that rows need often, calculated without a general function call. A value that one of
//! them has no short way for is given to the general call, so results are the same.

use super::*;
use crate::exec::functions::datetime::DateFormat;

pub(super) enum Native<'e> {
    /// `COALESCE` and `IFNULL`.
    FirstOf(Vec<Node<'e>>, CommonType),
    Concat {
        args: Vec<(Node<'e>, &'e Expr<'e>)>,
        /// Bytes that a result is expected to have.
        room: usize,
        /// Whether the result is a binary string.
        is_binary: bool,
    },
    /// `ROUND` of a column to a constant number of digits.
    Round {
        column: usize,
        digits: i32,
        general: Node<'e>,
    },
    /// `SUBSTRING` with a constant position and length.
    Substring {
        value: Node<'e>,
        position: i128,
        length: Option<i128>,
    },
    /// `STR_TO_DATE` with a literal format, and a buffer for text that is put together first.
    StrToDate(Node<'e>, DateFormat, RefCell<String>),
}

impl Compiler<'_> {
    /// A function call in the form that suits it best.
    pub(super) fn call_node<'e>(&self, mut call: FuncCall<'e>) -> Node<'e> {
        let common_type = |first: usize, digits| {
            CommonType::of(
                call.exprs[first..].iter(),
                digits,
                Some(self.env.scope),
                None,
                self.env.outer,
                self.env.ctx,
                self.env.params,
                &mut |e| self.operand_collation(e),
            )
            .ok()
        };
        let span = call.span;
        let native = match call.func {
            ScalarFunc::Coalesce | ScalarFunc::IfNull => match common_type(0, Digits::OfType) {
                Some(result) => {
                    let branches = call.args.into_iter().zip(call.exprs);
                    let args = branches.map(|(n, e)| converted(self.branch(e, n, result), result));
                    Native::FirstOf(args.collect(), result)
                }
                None => return Node::Call(Box::new(call)),
            },
            ScalarFunc::If if matches!(call.args[0], Node::Bool(_) | Node::Int(..)) => {
                let Some(result) = common_type(1, Digits::OfBranch) else {
                    return Node::Call(Box::new(call));
                };
                let mut args = call.args.into_iter();
                let (Some(condition), Some(then), Some(otherwise)) =
                    (args.next(), args.next(), args.next())
                else {
                    unreachable!("IF has three arguments");
                };
                let then = self.branch(&call.exprs[1], then, result);
                let otherwise = self.branch(&call.exprs[2], otherwise, result);
                let condition = match condition {
                    Node::Bool(pred) => *pred,
                    node => Pred::Truth(node, call.exprs[0].span),
                };
                return Node::Case {
                    whens: vec![(condition, converted(then, result))],
                    otherwise: Some(Box::new(converted(otherwise, result))),
                    result,
                };
            }
            ScalarFunc::Concat => {
                let room = |node: &Node<'_>| match node {
                    Node::Const(EvalValue::Text(s)) => s.len(),
                    _ => 16,
                };
                Native::Concat {
                    room: call.args.iter().map(room).sum(),
                    is_binary: is_binary_together(
                        call.exprs.iter().map(|e| self.operand_collation(e)),
                    ),
                    args: call
                        .args
                        .into_iter()
                        .zip(call.exprs)
                        .map(|(node, e)| (self.string_operand(e, node, false), e))
                        .collect(),
                }
            }
            ScalarFunc::Round => {
                let digits = match call.args.get(1) {
                    None => Some(0),
                    Some(Node::Const(EvalValue::Int(n))) => i32::try_from(*n).ok(),
                    Some(_) => None,
                };
                match (&call.args[0], digits) {
                    (&Node::Column(column), Some(digits)) => Native::Round {
                        column,
                        digits,
                        general: Node::Call(Box::new(call)),
                    },
                    _ => return Node::Call(Box::new(call)),
                }
            }
            ScalarFunc::Substring => {
                let number = |node: &Node<'_>| match node {
                    Node::Const(EvalValue::Int(n)) => Some(*n),
                    _ => None,
                };
                let (position, length) = match &call.args[1..] {
                    [position] => (number(position), None),
                    [position, length] => match number(length) {
                        Some(length) => (number(position), Some(length)),
                        None => (None, None),
                    },
                    _ => (None, None),
                };
                match position {
                    Some(position) => Native::Substring {
                        value: self.string_operand(&call.exprs[0], call.args.swap_remove(0), false),
                        position,
                        length,
                    },
                    None => return Node::Call(Box::new(call)),
                }
            }
            ScalarFunc::Registry(_) if call.name.eq_ignore_ascii_case("STR_TO_DATE") => {
                match &call.exprs[1].kind {
                    ExprKind::StrLit(format) => {
                        let format = DateFormat::new(format, true);
                        let text = call.args.swap_remove(0);
                        let text = self.string_operand(&call.exprs[0], text, false);
                        Native::StrToDate(text, format, RefCell::default())
                    }
                    _ => return Node::Call(Box::new(call)),
                }
            }
            _ => return Node::Call(Box::new(call)),
        };
        Node::Native(Box::new(native), span)
    }

    /// A function of integers, or a length, that is an integer itself.
    pub(super) fn int_call(&self, call: &FuncCall<'_>) -> Option<IntNode> {
        let is_text = |idx: usize| {
            find_col_def_by_global(self.env.scope, idx)
                .is_some_and(|(_, column)| column.col_type.is_text_like())
        };
        match (call.func, call.args.as_slice()) {
            (ScalarFunc::Length | ScalarFunc::CharLength, [Node::Column(idx)]) => is_text(*idx)
                .then_some(IntNode::Length {
                    column: *idx,
                    in_characters: matches!(call.func, ScalarFunc::CharLength),
                }),
            (ScalarFunc::Abs, [arg]) => Some(IntNode::Abs(Box::new(self.int_node(arg)?))),
            _ => None,
        }
    }
}

/// Adds the arguments of `CONCAT` to `out`. Returns `false` if the result is `NULL`.
fn join(
    args: &[(Node<'_>, &Expr<'_>)],
    is_binary: bool,
    out: &mut Joined,
    row: &RowRef<'_>,
    env: &Env<'_>,
) -> Result<bool, SqlError> {
    for (node, expr) in args {
        let pushed = match (node.text(row), &mut *out) {
            (Ok(Some(text)), Joined::Text(out)) => {
                out.push_str(text);
                true
            }
            (Ok(None), _) => false,
            _ => push_argument(node, expr, row, env, out, is_binary)?,
        };
        if !pushed || functions::over_max_packet(env.ctx, "concat", out.len() as u128) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A branch whose value becomes the type `result`, which can be done now for a constant.
fn converted(node: Node<'_>, result: CommonType) -> Node<'_> {
    match node {
        Node::Const(value) => Node::Const(result.convert(value).into_owned()),
        node => node,
    }
}

impl Node<'_> {
    /// The value if it is `NULL` or text that is already there: a constant, a column, or a part of
    /// one. This is much shorter than `eval`.
    #[inline]
    fn text<'r>(&'r self, row: &'r RowRef<'_>) -> Result<Option<&'r str>, NotInt> {
        match self {
            Self::Const(EvalValue::Text(text)) => Ok(Some(text)),
            Self::Column(idx) => row.text(*idx),
            Self::Native(native, _) => match &**native {
                Native::Substring {
                    value: Node::Column(idx),
                    position,
                    length,
                } if *position != 0 => {
                    if let Some(part) = row.ascii_part(*idx, *position, *length) {
                        return Ok(Some(part));
                    }
                    Ok(row
                        .text(*idx)?
                        .map(|text| &text[range_of_substring(text, *position, *length)]))
                }
                _ => Err(NotInt),
            },
            _ => Err(NotInt),
        }
    }
}

impl Native<'_> {
    /// Whether every value is a string or `NULL`.
    pub(super) const fn is_text(&self) -> bool {
        matches!(self, Self::Concat { .. } | Self::Substring { .. })
    }

    pub(super) fn eval<'r>(
        &'r self,
        row: &'r RowRef<'_>,
        env: &'r Env<'_>,
    ) -> Result<EvalValue<'r>, SqlError> {
        match self {
            Self::FirstOf(nodes, result) => {
                for node in nodes {
                    let value = node.eval(row, env)?;
                    if !matches!(value, EvalValue::Null) {
                        return Ok(result.convert(value));
                    }
                }
                Ok(EvalValue::Null)
            }
            Self::Concat {
                args,
                room,
                is_binary,
            } => {
                let mut out = Joined::Text(String::with_capacity(*room));
                if !join(args, *is_binary, &mut out, row, env)? {
                    return Ok(EvalValue::Null);
                }
                Ok(out.into_value())
            }
            Self::Substring {
                value,
                position,
                length,
            } => match value.eval(row, env)? {
                EvalValue::Null => Ok(EvalValue::Null),
                value => Ok(substring(value, *position, *length)),
            },
            Self::StrToDate(text, format, buffer) => {
                if let Node::Native(native, _) = text
                    && let Self::Concat {
                        args, is_binary, ..
                    } = &**native
                    && let Ok(mut buffer) = buffer.try_borrow_mut()
                {
                    let mut out = std::mem::take(&mut *buffer);
                    out.clear();
                    let mut out = Joined::Text(out);
                    if !join(args, *is_binary, &mut out, row, env)? {
                        return Ok(EvalValue::Null);
                    }
                    return Ok(match out {
                        Joined::Text(text) => {
                            let value = EvalValue::Text(Cow::Borrowed(&text));
                            let date = format.read(&value, env.ctx);
                            *buffer = text;
                            date
                        }
                        bytes => format.read(&bytes.into_value(), env.ctx),
                    });
                }
                Ok(format.read(&text.eval(row, env)?, env.ctx))
            }
            Self::Round {
                column,
                digits,
                general,
            } => match row.column(*column)? {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Decimal(d) => {
                    match rounded(d, *digits).map_or_else(|| d.round_to(*digits), Ok) {
                        Ok(d) => Ok(EvalValue::Decimal(d)),
                        Err(_) => general.eval(row, env),
                    }
                }
                _ => general.eval(row, env),
            },
        }
    }
}

/// `ROUND` of a number that fits in 64 bits, whose division is much faster than that of 128 bits.
fn rounded(d: DecimalVal, digits: i32) -> Option<DecimalVal> {
    let digits = u8::try_from(digits).ok()?;
    let dropped = d.scale().checked_sub(digits)?;
    if d.has_hidden() || dropped == 0 || dropped > 18 {
        return None;
    }
    let number = i64::try_from(d.small()?).ok()?;
    let unit = 10i64.pow(dropped.into());
    let (mut whole, rest) = (number / unit, number % unit);
    if rest.unsigned_abs() * 2 >= unit.unsigned_abs() {
        whole += number.signum();
    }
    Some(DecimalVal::new(whole.into(), digits))
}

/// Adds an argument of `CONCAT`. Returns `false` if it is `NULL`.
fn is_call_of_latin1(call: &Expr<'_>, env: &Env<'_>) -> Result<bool, SqlError> {
    let ExprKind::FuncCall { args, .. } = &call.kind else {
        return Ok(false);
    };
    let outer = env.outer.map(OuterScope::Ctx);
    let of = correlated_collation(&args[0], Some(env.scope), None, outer.as_ref(), env.ctx)?;
    Ok(functions::is_latin1(of))
}

fn push_argument(
    node: &Node<'_>,
    expr: &Expr<'_>,
    row: &RowRef<'_>,
    env: &Env<'_>,
    out: &mut Joined,
    is_binary: bool,
) -> Result<bool, SqlError> {
    if let (Node::Call(call), Joined::Text(text)) = (node, &mut *out)
        && let (ScalarFunc::Upper | ScalarFunc::Lower, [arg]) = (call.func, call.args.as_slice())
    {
        let value = arg.eval(row, env)?;
        match value {
            EvalValue::Null => return Ok(false),
            EvalValue::DateTime(_) | EvalValue::Time(_) => {
                out.push_argument(expr, &node.eval(row, env)?, || is_binary);
            }
            EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) => {
                out.push_argument(expr, &value, || is_binary);
            }
            _ => {
                let upper = matches!(call.func, ScalarFunc::Upper);
                let value = eval_value_text(&value);
                if functions::latin1_differs(&value, upper) && is_call_of_latin1(expr, env)? {
                    text.push_str(&functions::latin1_in_case(&value, upper));
                } else {
                    push_in_case(text, &value, upper);
                }
            }
        }
        return Ok(true);
    }
    let value = node.eval(row, env)?;
    if matches!(value, EvalValue::Null) {
        return Ok(false);
    }
    out.push_argument(expr, &value, || is_binary);
    Ok(true)
}
