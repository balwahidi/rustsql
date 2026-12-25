//! `ExtractValue` and `UpdateXML`.

use std::cell::RefCell;
use std::rc::Rc;

use super::string::{Str, string_value, text_result};
use super::*;

mod document;
mod xpath;

use document::{Document, Kind, Node};
use xpath::{Arithmetic, Axis, Compare, Expr as Path, Failure, Function as PathFunction, Nodes};

/// Characters of an XPath that an error shows.
const SHOWN: usize = 32;

fn xpath_error(message: String, span: Span) -> SqlError {
    SqlError::new(ErrorCategory::Syntax, 1105, "HY000", message, Some(span))
}

/// The last XPath and its text: every row has the same.
type LastPath = Option<(String, Rc<Path>)>;

/// Parses the XPath, or finds it if it was the last.
fn parsed(text: &str, span: Span) -> Result<Rc<Path>, SqlError> {
    thread_local! {
        static LAST: RefCell<LastPath> = const { RefCell::new(None) };
    }
    let known = LAST.with_borrow(|last| match last {
        Some((known, path)) if known == text => Some(Rc::clone(path)),
        _ => None,
    });
    if let Some(path) = known {
        return Ok(path);
    }
    let path = Rc::new(xpath::parse(text).map_err(|failure| {
        let rest = |at: usize| text[at..].chars().take(SHOWN).collect::<String>();
        let message = match failure {
            Failure::Syntax { at } => format!("XPATH syntax error: '{}'", rest(at)),
            Failure::TwoNodeSets { at } => format!(
                "XPATH error: comparison of two nodesets is not supported: '{}'",
                rest(at)
            ),
            Failure::UnknownVariable { at } => {
                format!("Unknown XPATH variable at: '{}'", rest(at))
            }
        };
        xpath_error(message, span)
    })?);
    LAST.set(Some((text.to_owned(), Rc::clone(&path))));
    Ok(path)
}

/// A node, its position among the nodes that a step found from one other node, and in a condition
/// how many nodes there are.
#[derive(Clone, Copy)]
struct Found {
    node: usize,
    position: usize,
    size: usize,
}

impl Found {
    fn new(node: usize, position: usize) -> Self {
        Self {
            node,
            position,
            size: 0,
        }
    }
}

/// The value of an expression that gives no nodes.
#[derive(Clone)]
enum Scalar {
    Value(EvalValue<'static>),
    /// A `DOUBLE` that is printed with so many digits after the point.
    Real(f64, Option<u8>),
}

impl Scalar {
    const fn truth(is_true: bool) -> Self {
        Self::Value(EvalValue::Int(is_true as i128))
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Value(EvalValue::Null))
    }

    fn text(&self) -> String {
        match self {
            Self::Value(value) => eval_value_to_string(value),
            Self::Real(number, Some(digits)) => format!("{number:.*}", usize::from(*digits)),
            Self::Real(number, None) if *number == 0.0 && number.is_sign_negative() => {
                "-0".to_owned()
            }
            Self::Real(number, None) => eval_value_to_string(&EvalValue::Float(*number)),
        }
    }

    fn value(self) -> EvalValue<'static> {
        match self {
            Self::Value(value) => value,
            Self::Real(number, _) => EvalValue::Float(number),
        }
    }

    /// Whether arithmetic with it is that of `DOUBLE`.
    fn is_real(&self) -> bool {
        matches!(
            self,
            Self::Real(..)
                | Self::Value(EvalValue::Text(_) | EvalValue::Float(_) | EvalValue::Float32(_))
        )
    }

    /// The digits after the point that a result of `DOUBLE` arithmetic has from this operand.
    const fn digits(&self) -> Option<u8> {
        match self {
            Self::Real(_, digits) => *digits,
            Self::Value(EvalValue::Int(_) | EvalValue::UInt(_)) => Some(0),
            Self::Value(EvalValue::Decimal(d)) => Some(d.shown_scale()),
            Self::Value(_) => None,
        }
    }
}

/// Evaluates an XPath for one document.
struct Evaluation<'d, 'c> {
    document: &'d Document<'d>,
    collation: Collation,
    ctx: EvalCtx<'c>,
    span: Span,
}

impl Evaluation<'_, '_> {
    /// The nodes; `current` is the one that the condition is tested for in which `nodes` are.
    fn nodes(&self, nodes: &Nodes, current: Option<Found>) -> Result<Vec<Found>, SqlError> {
        Ok(match nodes {
            Nodes::Root => vec![Found::new(0, 0)],
            Nodes::Current => current.into_iter().collect(),
            Nodes::Step { from, axis, name } => {
                let from = self.nodes(from, current)?;
                self.step(&from, *axis, name.as_deref())
            }
            Nodes::Filter { from, condition } => {
                let from = self.nodes(from, current)?;
                let mut kept = Vec::new();
                for found in &from {
                    if self.truth(condition, Some(self.tested(*found, from.len())))? {
                        kept.push(Found::new(found.node, kept.len()));
                    }
                }
                kept
            }
            Nodes::At { from, position } => {
                let from = self.nodes(from, current)?;
                let mut kept = Vec::new();
                for found in &from {
                    let wanted = self.scalar(position, Some(self.tested(*found, from.len())))?;
                    if self.integer(&wanted) == found.position as i128 + 1 {
                        kept.push(Found::new(found.node, kept.len()));
                    }
                }
                kept
            }
            Nodes::Union(left, right) => {
                let mut all: Vec<usize> = self
                    .nodes(left, current)?
                    .into_iter()
                    .chain(self.nodes(right, current)?)
                    .map(|found| found.node)
                    .collect();
                all.sort_unstable();
                all.dedup();
                numbered(all.into_iter()).collect()
            }
        })
    }

    fn tested(&self, found: Found, size: usize) -> Found {
        Found { size, ..found }
    }

    fn step(&self, from: &[Found], axis: Axis, name: Option<&str>) -> Vec<Found> {
        let nodes = &self.document.nodes;
        let fits = |node: usize| {
            let node = &nodes[node];
            name.is_none_or(|name| &self.document.text[node.start..node.end] == name.as_bytes())
        };
        let mut found = Vec::new();
        match axis {
            Axis::Child | Axis::Attribute => {
                let kind = if axis == Axis::Attribute {
                    Kind::Attribute
                } else {
                    Kind::Tag
                };
                for start in from {
                    let children = self
                        .document
                        .below(start.node)
                        .filter(|(at, n)| n.parent == start.node && n.kind == kind && fits(*at));
                    found.extend(numbered(children.map(|(at, _)| at)));
                }
            }
            Axis::Descendant { or_self } => {
                for start in from {
                    let below = self
                        .document
                        .below(start.node)
                        .filter(|(at, n)| n.kind == Kind::Tag && fits(*at))
                        .map(|(at, _)| at);
                    let own = (or_self && fits(start.node)).then_some(start.node);
                    found.extend(numbered(own.into_iter().chain(below)));
                }
            }
            Axis::Itself => {
                for start in from.iter().filter(|start| fits(start.node)) {
                    found.push(Found::new(start.node, 0));
                }
            }
            Axis::Parent => {
                let mut parents: Vec<usize> = from
                    .iter()
                    .filter(|start| start.node != 0)
                    .map(|start| nodes[start.node].parent)
                    .filter(|&parent| fits(parent))
                    .collect();
                parents.sort_unstable();
                parents.dedup();
                found.extend(numbered(parents.into_iter()));
            }
            Axis::Ancestor { or_self } => {
                let mut ancestors = Vec::new();
                for start in from {
                    if or_self && fits(start.node) {
                        ancestors.push(start.node);
                    }
                    let mut above = nodes[start.node].parent;
                    // Without the root.
                    while nodes[above].parent != above {
                        if fits(above) {
                            ancestors.push(above);
                        }
                        above = nodes[above].parent;
                    }
                }
                // The nearest is the first. A node that is found more than once counts each time.
                let mut position = ancestors.len();
                ancestors.sort_unstable();
                ancestors.dedup();
                for node in ancestors {
                    position -= 1;
                    found.push(Found::new(node, position));
                }
            }
        }
        found
    }

    /// The texts directly in the nodes, with a space between them.
    fn text_of(&self, nodes: &[Found]) -> String {
        let mut texts: Vec<(usize, &[u8])> = nodes
            .iter()
            .flat_map(|found| self.document.texts(found.node))
            .collect();
        texts.sort_unstable_by_key(|&(at, _)| at);
        texts.dedup_by_key(|&mut (at, _)| at);
        let mut out = String::new();
        for (_, text) in texts {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&String::from_utf8_lossy(text));
        }
        out
    }

    fn scalar(&self, path: &Path, current: Option<Found>) -> Result<Scalar, SqlError> {
        Ok(match path {
            Path::Nodes(nodes) => {
                let nodes = self.nodes(nodes, current)?;
                Scalar::Value(EvalValue::Text(Cow::Owned(self.text_of(&nodes))))
            }
            Path::Integer(n) => Scalar::Value(EvalValue::Int((*n).into())),
            Path::Real(number, digits) => Scalar::Real(*number, Some(*digits)),
            Path::Text(text) => Scalar::Value(EvalValue::Text(Cow::Owned(text.clone()))),
            Path::Variable(name) => {
                let value = value_to_eval(&self.ctx.get_user_var(name)).into_owned();
                Scalar::Value(match value {
                    EvalValue::Bytes(bytes) => {
                        EvalValue::Text(Cow::Owned(String::from_utf8_lossy(&bytes).into_owned()))
                    }
                    value => value,
                })
            }
            Path::Negate(operand) => match self.scalar(operand, current)? {
                value if value.is_null() => value,
                Scalar::Value(EvalValue::Decimal(d)) => {
                    Scalar::Value(d.checked_neg().map_or(EvalValue::Null, EvalValue::Decimal))
                }
                Scalar::Value(value @ (EvalValue::Int(_) | EvalValue::UInt(_))) => {
                    let zero = EvalValue::Int(0);
                    Scalar::Value(eval_arithmetic(
                        BinaryOp::Sub,
                        zero,
                        value,
                        self.ctx,
                        self.span,
                    )?)
                }
                value => Scalar::Real(-self.real(&value)?, value.digits()),
            },
            Path::Arithmetic(operator, operands) => {
                let mut left = self.scalar(&operands.0, current)?;
                let mut right = self.scalar(&operands.1, current)?;
                if *operator == Arithmetic::Divide && !left.is_null() && !right.is_null() {
                    left = self.dividend(&operands.0, left);
                    right = self.dividend(&operands.1, right);
                }
                self.arithmetic(*operator, left, right)?
            }
            Path::Compare(..) | Path::AnyNode(..) | Path::And(_) | Path::Or(_) => {
                match self.condition(path, current)? {
                    TriBool::Unknown => Scalar::Value(EvalValue::Null),
                    truth => Scalar::truth(truth.is_true()),
                }
            }
            Path::Call(function, args) => self.call(*function, args, current)?,
        })
    }

    /// An operand of `div`. MySQL reads a string that it has computed as if it stored it in a
    /// column, and only cares if there is no number at all.
    fn dividend(&self, path: &Path, value: Scalar) -> Scalar {
        let Scalar::Value(EvalValue::Text(text)) = &value else {
            return value;
        };
        if matches!(path, Path::Text(_) | Path::Variable(_)) {
            return value;
        }
        Scalar::Value(
            match DecimalVal::parse_str(crate::exec::ignore::numeric_prefix(text)) {
                Ok(number) => EvalValue::Decimal(number),
                Err(_) => {
                    let message = "Incorrect DECIMAL value: '0' for column '' at row -1";
                    self.ctx.config.functions.warn(1366, message.to_owned());
                    EvalValue::Int(0)
                }
            },
        )
    }

    fn arithmetic(
        &self,
        operator: Arithmetic,
        left: Scalar,
        right: Scalar,
    ) -> Result<Scalar, SqlError> {
        if left.is_null() || right.is_null() {
            return Ok(Scalar::Value(EvalValue::Null));
        }
        if operator == Arithmetic::Divide {
            // MySQL takes the operator `DIV` for `div`.
            let operands = [left.value(), right.value()];
            let divide = operators::Operator::IntDivide;
            return divide
                .apply(&operands, &[], self.ctx, self.span)
                .map(Scalar::Value);
        }
        if left.is_real() || right.is_real() {
            let digits = left.digits().zip(right.digits()).map(|(a, b)| a.max(b));
            let (a, b) = (self.real(&left)?, self.real(&right)?);
            let result = match operator {
                Arithmetic::Add => a + b,
                Arithmetic::Subtract => a - b,
                Arithmetic::Multiply => a * b,
                _ if b == 0.0 => return Ok(Scalar::Value(EvalValue::Null)),
                _ => a % b,
            };
            return Ok(Scalar::Real(result, digits));
        }
        let (left, right) = (left.value(), right.value());
        let operator = match operator {
            Arithmetic::Add => BinaryOp::Add,
            Arithmetic::Subtract => BinaryOp::Sub,
            Arithmetic::Multiply => BinaryOp::Mul,
            _ => return eval_modulo(left, right, self.ctx, self.span).map(Scalar::Value),
        };
        eval_arithmetic(operator, left, right, self.ctx, self.span).map(Scalar::Value)
    }

    fn real(&self, value: &Scalar) -> Result<f64, SqlError> {
        match value {
            Scalar::Real(number, _) => Ok(*number),
            Scalar::Value(EvalValue::Text(text)) => {
                convert::double_of_text(text, self.ctx, self.span)
            }
            Scalar::Value(value) => Ok(eval_as_f64(value).unwrap_or(0.0)),
        }
    }

    fn integer(&self, value: &Scalar) -> i128 {
        match value {
            Scalar::Real(number, _) => number.round_ties_even() as i128,
            Scalar::Value(EvalValue::Text(text)) => {
                let trimmed = text.trim();
                let end = trimmed
                    .char_indices()
                    .find(|&(at, c)| !(c.is_ascii_digit() || at == 0 && matches!(c, '-' | '+')))
                    .map_or(trimmed.len(), |(at, _)| at);
                let number = trimmed[..end].parse();
                if number.is_err() || end < trimmed.len() {
                    let message = format!("Truncated incorrect INTEGER value: '{text}'");
                    self.ctx.config.functions.warn(1292, message);
                }
                number.unwrap_or(0)
            }
            Scalar::Value(EvalValue::Decimal(d)) => d.to_i128_rounded(),
            Scalar::Value(value) => eval_as_i128(value).unwrap_or(0),
        }
    }

    /// A set of nodes is true if it is one node.
    fn truth(&self, path: &Path, current: Option<Found>) -> Result<bool, SqlError> {
        Ok(self.condition(path, current)?.is_true())
    }

    fn condition(&self, path: &Path, current: Option<Found>) -> Result<TriBool, SqlError> {
        Ok(match path {
            Path::Nodes(nodes) => TriBool::from_bool(self.nodes(nodes, current)?.len() == 1),
            Path::And(operands) => match self.condition(&operands.0, current)? {
                TriBool::False => TriBool::False,
                left => match (left, self.condition(&operands.1, current)?) {
                    (_, TriBool::False) => TriBool::False,
                    (TriBool::True, TriBool::True) => TriBool::True,
                    _ => TriBool::Unknown,
                },
            },
            Path::Or(operands) => match self.condition(&operands.0, current)? {
                TriBool::True => TriBool::True,
                left => match (left, self.condition(&operands.1, current)?) {
                    (_, TriBool::True) => TriBool::True,
                    (TriBool::False, TriBool::False) => TriBool::False,
                    _ => TriBool::Unknown,
                },
            },
            Path::Compare(operator, operands) => {
                let left = self.scalar(&operands.0, current)?.value();
                let right = self.scalar(&operands.1, current)?.value();
                self.compares(*operator, &left, &right)?
            }
            Path::AnyNode(operator, nodes, value) => {
                let nodes = self.nodes(nodes, current)?;
                let mut any = false;
                'nodes: for found in nodes {
                    for (_, text) in self.document.texts(found.node) {
                        let text = EvalValue::Text(String::from_utf8_lossy(text));
                        let value = self.scalar(value, current)?.value();
                        if self.compares(*operator, &text, &value)?.is_true() {
                            any = true;
                            break 'nodes;
                        }
                    }
                }
                TriBool::from_bool(any)
            }
            other => {
                let value = self.scalar(other, current)?;
                if value.is_null() {
                    TriBool::Unknown
                } else {
                    TriBool::from_bool(self.real(&value)? != 0.0)
                }
            }
        })
    }

    fn compares(
        &self,
        operator: Compare,
        left: &EvalValue<'_>,
        right: &EvalValue<'_>,
    ) -> Result<TriBool, SqlError> {
        let operator = match operator {
            Compare::Equal => BinaryOp::Eq,
            Compare::NotEqual => BinaryOp::Neq,
            Compare::Less => BinaryOp::Lt,
            Compare::LessOrEqual => BinaryOp::LtEq,
            Compare::Greater => BinaryOp::Gt,
            Compare::GreaterOrEqual => BinaryOp::GtEq,
        };
        compare_eval_values_collated(left, right, operator, self.collation, self.ctx, self.span)
    }

    fn call(
        &self,
        function: PathFunction,
        args: &[Path],
        current: Option<Found>,
    ) -> Result<Scalar, SqlError> {
        let null = || Ok(Scalar::Value(EvalValue::Null));
        let number = |n: usize| Scalar::Value(EvalValue::Int(n as i128));
        let whole = |round: fn(f64) -> f64| -> Result<Scalar, SqlError> {
            let value = self.scalar(&args[0], current)?;
            Ok(match value {
                Scalar::Value(EvalValue::Null | EvalValue::Int(_) | EvalValue::UInt(_)) => value,
                value => Scalar::Real(round(self.real(&value)?), Some(0)),
            })
        };
        Ok(match function {
            PathFunction::True => Scalar::truth(true),
            PathFunction::False => Scalar::truth(false),
            PathFunction::Position => number(current.map_or(0, |found| found.position + 1)),
            PathFunction::Last => number(current.map_or(1, |found| found.size)),
            PathFunction::Boolean => Scalar::truth(self.truth(&args[0], current)?),
            PathFunction::Not => match self.condition(&args[0], current)? {
                TriBool::Unknown => return null(),
                truth => Scalar::truth(!truth.is_true()),
            },
            PathFunction::Number => match args.first() {
                Some(arg) => Scalar::Real(self.real(&self.scalar(arg, current)?)?, None),
                None => Scalar::Real(0.0, None),
            },
            PathFunction::Round => whole(f64::round_ties_even)?,
            PathFunction::Floor => whole(f64::floor)?,
            PathFunction::Ceiling => whole(f64::ceil)?,
            PathFunction::Count => match &args[0] {
                Path::Nodes(nodes) => number(self.nodes(nodes, current)?.len()),
                _ => return null(),
            },
            PathFunction::Sum => {
                let Path::Nodes(nodes) = &args[0] else {
                    return null();
                };
                let mut sum = 0.0;
                for found in self.nodes(nodes, current)? {
                    for (_, text) in self.document.texts(found.node) {
                        sum += parse_leading_f64_mysql(&String::from_utf8_lossy(text));
                    }
                }
                Scalar::Real(sum, None)
            }
            PathFunction::Concat => {
                // MySQL leaves out what follows the first two.
                let left = self.scalar(&args[0], current)?;
                let right = self.scalar(&args[1], current)?;
                if left.is_null() || right.is_null() {
                    return null();
                }
                Scalar::Value(EvalValue::Text(Cow::Owned(left.text() + &right.text())))
            }
            PathFunction::Contains => {
                let text = self.scalar(&args[0], current)?;
                let part = self.scalar(&args[1], current)?;
                let text_of = |s: &Scalar| EvalValue::Text(Cow::Owned(s.text()));
                let is_in = !text.is_null()
                    && !part.is_null()
                    && locate(self.collation, &text_of(&text), &text_of(&part), 1) > 0;
                Scalar::truth(is_in)
            }
            PathFunction::StringLength => {
                let text = self.scalar(&args[0], current)?;
                if text.is_null() {
                    return null();
                }
                number(text.text().chars().count())
            }
            PathFunction::Substring => {
                let text = self.scalar(&args[0], current)?;
                let start = self.scalar(&args[1], current)?;
                let length = args
                    .get(2)
                    .map(|arg| self.scalar(arg, current))
                    .transpose()?;
                let is_null = text.is_null()
                    || start.is_null()
                    || length.as_ref().is_some_and(Scalar::is_null);
                if is_null {
                    return null();
                }
                let chars: Vec<char> = text.text().chars().collect();
                let count = chars.len() as i128;
                let start = match self.integer(&start) {
                    start @ 1.. => start - 1,
                    0 => count,
                    start => {
                        if -start > count {
                            count
                        } else {
                            count + start
                        }
                    }
                }
                .min(count);
                let length = length.map_or(count, |length| self.integer(&length).max(0));
                let part = chars
                    .iter()
                    .skip(start as usize)
                    .take(length.min(count) as usize)
                    .collect();
                Scalar::Value(EvalValue::Text(Cow::Owned(part)))
            }
        })
    }
}

fn numbered(nodes: impl Iterator<Item = usize>) -> impl Iterator<Item = Found> {
    nodes
        .enumerate()
        .map(|(position, node)| Found::new(node, position))
}

/// Reads the document, or gives MySQL's warning.
fn read<'t>(text: &'t [u8], ctx: EvalCtx<'_>) -> Option<Document<'t>> {
    match Document::parse(text) {
        Ok(document) => Some(document),
        Err(error) => {
            let message = format!("Incorrect XML value: '{error}'");
            ctx.config.functions.warn(1525, message);
            None
        }
    }
}

/// The document and the XPath of a call, `None` if one is `NULL`.
type Arguments = Option<(Str, Rc<Path>)>;

fn arguments(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<Arguments, SqlError> {
    let Some(path) = call.string(1)? else {
        return Ok(None);
    };
    let path = parsed(&String::from_utf8_lossy(&path.bytes), call.span)?;
    Ok(call.string(0)?.map(|xml| (xml, path)))
}

fn evaluation<'d, 'c>(
    call: &Call<'c, '_, '_, '_, '_>,
    document: &'d Document<'d>,
) -> Result<Evaluation<'d, 'c>, SqlError> {
    let (xml, path) = (call.collation(0)?, call.collation(1)?);
    Ok(Evaluation {
        document,
        collation: resolve_binary_collation(xml, path, Some(call.span))?.collation,
        ctx: call.ctx,
        span: call.span,
    })
}

fn extract_value(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some((xml, path)) = arguments(call)? else {
        return Ok(EvalValue::Null);
    };
    let Some(document) = read(&xml.bytes, call.ctx) else {
        return Ok(EvalValue::Null);
    };
    let value = evaluation(call, &document)?.scalar(&path, None)?;
    if value.is_null() {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(xml.binary, value.text().into_bytes()))
}

fn update_xml(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some((xml, path)) = arguments(call)? else {
        return Ok(EvalValue::Null);
    };
    let Some(document) = read(&xml.bytes, call.ctx) else {
        return Ok(EvalValue::Null);
    };
    let Some(new) = call.string(2)? else {
        return Ok(EvalValue::Null);
    };
    let Path::Nodes(nodes) = &*path else {
        return Ok(EvalValue::Null);
    };
    let nodes = evaluation(call, &document)?.nodes(nodes, None)?;
    let updated = match nodes[..] {
        [Found { node: 0, .. }] => new.bytes,
        [found] => {
            let Node {
                kind, start, close, ..
            } = document.nodes[found.node];
            // The signs around a tag go with it.
            let sign = usize::from(kind == Kind::Tag);
            let rest = xml.bytes.get(close + sign..).unwrap_or(&[]);
            [&xml.bytes[..start - sign], &new.bytes, rest].concat()
        }
        // MySQL changes nothing if there are more nodes, or none.
        _ => xml.bytes.clone(),
    };
    Ok(string_value(xml.binary || new.binary, updated))
}

/// The type of the result, or MySQL's error for an XPath that is not the same for all rows.
fn result_type(args: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    let path = args[1].expr;
    if expr_has_any_column(path) || matches!(path.kind, ExprKind::ScalarSubquery(_)) {
        let message = "Only constant XPATH queries are supported".to_owned();
        return Err(xpath_error(message, path.span));
    }
    let is_binary = args.iter().any(ArgType::is_binary);
    Ok(text_result(is_binary, u64::from(u32::MAX / 4), false))
}

const XML: Function = Function {
    collation: CollationRule::Text(|_| true),
    result: result_type,
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["EXTRACTVALUE"],
        min_args: 2,
        max_args: 2,
        eval: |call| extract_value(call),
        ..XML
    },
    Function {
        names: &["UPDATEXML"],
        min_args: 3,
        max_args: 3,
        eval: |call| update_xml(call),
        ..XML
    },
];
