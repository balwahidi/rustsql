//! The parser for the XPath of `ExtractValue` and `UpdateXML`. MySQL has its own subset of the
//! language, and does not go back over tokens that it has read; both are the same here.

use std::rc::Rc;

/// The steps that MySQL knows. It takes the others that XPath has for `Child`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Axis {
    Child,
    Attribute,
    Parent,
    Itself,
    Ancestor { or_self: bool },
    Descendant { or_self: bool },
}

/// An expression that gives nodes.
#[derive(Debug)]
pub(super) enum Nodes {
    Root,
    /// The node that a condition in brackets is tested for.
    Current,
    Step {
        from: Rc<Nodes>,
        axis: Axis,
        /// `None` for `*`.
        name: Option<String>,
    },
    /// `from[condition]`
    Filter {
        from: Rc<Nodes>,
        condition: Expr,
    },
    /// `from[position]`
    At {
        from: Rc<Nodes>,
        position: Expr,
    },
    Union(Rc<Nodes>, Rc<Nodes>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Compare {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

impl Compare {
    fn reversed(self) -> Self {
        match self {
            Self::Less => Self::Greater,
            Self::LessOrEqual => Self::GreaterOrEqual,
            Self::Greater => Self::Less,
            Self::GreaterOrEqual => Self::LessOrEqual,
            same => same,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arithmetic {
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Function {
    Boolean,
    Ceiling,
    Concat,
    Contains,
    Count,
    False,
    Floor,
    Last,
    Not,
    Number,
    Position,
    Round,
    StringLength,
    Substring,
    Sum,
    True,
}

#[derive(Debug)]
pub(super) enum Expr {
    Nodes(Rc<Nodes>),
    Integer(i64),
    /// With its digits after the point.
    Real(f64, u8),
    Text(String),
    Variable(String),
    Negate(Box<Expr>),
    Arithmetic(Arithmetic, Box<(Expr, Expr)>),
    Compare(Compare, Box<(Expr, Expr)>),
    /// Whether the text of one of the nodes compares so with the value.
    AnyNode(Compare, Rc<Nodes>, Box<Expr>),
    And(Box<(Expr, Expr)>),
    Or(Box<(Expr, Expr)>),
    Call(Function, Vec<Expr>),
}

impl Expr {
    /// Whether it is a condition in brackets, not the position of a node.
    fn is_condition(&self) -> bool {
        match self {
            Self::Nodes(_) | Self::Compare(..) | Self::AnyNode(..) | Self::And(_) | Self::Or(_) => {
                true
            }
            Self::Call(function, _) => matches!(
                function,
                Function::Boolean
                    | Function::Contains
                    | Function::False
                    | Function::Not
                    | Function::True
            ),
            _ => false,
        }
    }
}

/// Why a path is no path; `at` is where the rest begins.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Syntax { at: usize },
    TwoNodeSets { at: usize },
    UnknownVariable { at: usize },
}

pub(super) fn parse(text: &str) -> Result<Expr, Failure> {
    let mut parser = Parser {
        text,
        last: Token::EMPTY,
        read: Token::EMPTY,
        failed: false,
        failure: None,
        context: None,
        depth: 0,
        tokens: 0,
    };
    parser.last = parser.scan(0);
    let parsed = parser.or();
    match parsed {
        Some(expr) if parser.term(Kind::End) => Ok(expr),
        _ => Err(parser.failure.unwrap_or(Failure::Syntax {
            at: parser.last.start,
        })),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    End,
    Error,
    Name,
    Digits,
    Text,
    Function(Function),
    Axis(Axis),
    NodeType,
    And,
    Or,
    Div,
    Mod,
    Sign(u8),
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: Kind,
    start: usize,
    end: usize,
}

impl Token {
    const EMPTY: Self = Self {
        kind: Kind::End,
        start: 0,
        end: 0,
    };
}

/// Tokens that an expression may have, so that none exhausts the stack.
const MAX_TOKENS: u32 = 1000;

/// Nested parentheses, signs and brackets that an expression may have.
const MAX_DEPTH: u32 = 100;

const FUNCTIONS: [(&str, Function, usize, usize); 16] = [
    ("boolean", Function::Boolean, 1, 1),
    ("ceiling", Function::Ceiling, 1, 1),
    ("concat", Function::Concat, 2, 255),
    ("contains", Function::Contains, 2, 2),
    ("count", Function::Count, 1, 1),
    ("false", Function::False, 0, 0),
    ("floor", Function::Floor, 1, 1),
    ("last", Function::Last, 0, 0),
    ("not", Function::Not, 1, 1),
    ("number", Function::Number, 0, 1),
    ("position", Function::Position, 0, 0),
    ("round", Function::Round, 1, 1),
    ("string-length", Function::StringLength, 0, 1),
    ("substring", Function::Substring, 2, 3),
    ("sum", Function::Sum, 1, 1),
    ("true", Function::True, 0, 0),
];

const AXES: [(&str, Axis); 13] = [
    ("ancestor", Axis::Ancestor { or_self: false }),
    ("ancestor-or-self", Axis::Ancestor { or_self: true }),
    ("attribute", Axis::Attribute),
    ("child", Axis::Child),
    ("descendant", Axis::Descendant { or_self: false }),
    ("descendant-or-self", Axis::Descendant { or_self: true }),
    ("following", Axis::Child),
    ("following-sibling", Axis::Child),
    ("namespace", Axis::Child),
    ("parent", Axis::Parent),
    ("preceding", Axis::Child),
    ("preceding-sibling", Axis::Child),
    ("self", Axis::Itself),
];

const NODE_TYPES: [&str; 4] = ["comment", "node", "processing-instruction", "text"];

const OPERATORS: [(&str, Kind); 4] = [
    ("and", Kind::And),
    ("div", Kind::Div),
    ("mod", Kind::Mod),
    ("or", Kind::Or),
];

fn find<T: Copy>(table: &[(&str, T)], name: &str) -> Option<T> {
    table
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|&(_, value)| value)
}

/// Every method that gives `Option` or `bool` has failed with `None` or `false`; what it has read
/// until then stays read.
struct Parser<'t> {
    text: &'t str,
    /// The token that comes next.
    last: Token,
    /// The token before it.
    read: Token,
    /// No alternative is tried any more.
    failed: bool,
    failure: Option<Failure>,
    /// The nodes that a path without a slash at its start begins at.
    context: Option<Rc<Nodes>>,
    depth: u32,
    tokens: u32,
}

impl Parser<'_> {
    fn scan(&self, from: usize) -> Token {
        let rest = &self.text[from..];
        let start = from + (rest.len() - rest.trim_start_matches(' ').len());
        let rest = &self.text[start..];
        let token = |kind, len: usize| Token {
            kind,
            start,
            end: start + len,
        };
        let Some(first) = rest.chars().next() else {
            return token(Kind::End, 0);
        };
        if first.is_alphabetic() || first == '_' {
            let len = rest
                .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .unwrap_or(rest.len());
            let (name, after) = rest.split_at(len);
            let kind = if after.starts_with('(') {
                FUNCTIONS
                    .iter()
                    .find(|f| f.0.eq_ignore_ascii_case(name))
                    .map(|f| Kind::Function(f.1))
                    .or_else(|| {
                        let is_type = NODE_TYPES.iter().any(|t| t.eq_ignore_ascii_case(name));
                        is_type.then_some(Kind::NodeType)
                    })
            } else if after.starts_with("::") {
                find(&AXES, name).map(Kind::Axis)
            } else {
                find(&OPERATORS, name)
            };
            return token(kind.unwrap_or(Kind::Name), len);
        }
        match first {
            '!' | '$' | '(' | ')' | '*' | '+' | ',' | '-' | '.' | '/' | ':' | '<' | '=' | '>'
            | '@' | '[' | ']' | '|' => token(Kind::Sign(first as u8), 1),
            '0'..='9' => {
                let len = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len());
                token(Kind::Digits, len)
            }
            '"' | '\'' => match rest[1..].find(first) {
                Some(len) => token(Kind::Text, len + 2),
                None => token(Kind::Error, rest.len()),
            },
            other => token(Kind::Error, other.len_utf8()),
        }
    }

    /// Reads the next token if it is of this kind.
    fn term(&mut self, kind: Kind) -> bool {
        if self.failed || self.last.kind != kind {
            return false;
        }
        self.tokens += 1;
        if self.tokens > MAX_TOKENS {
            self.failed = true;
            return false;
        }
        self.read = self.last;
        self.last = self.scan(self.last.end);
        true
    }

    fn sign(&mut self, sign: u8) -> bool {
        self.term(Kind::Sign(sign))
    }

    fn fail<T>(&mut self) -> Option<T> {
        self.failed = true;
        None
    }

    /// Runs `parse` one level deeper, so that no text can exhaust the stack.
    fn nested<T>(&mut self, parse: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_DEPTH {
            return self.fail();
        }
        self.depth += 1;
        let parsed = parse(self);
        self.depth -= 1;
        parsed
    }

    fn or(&mut self) -> Option<Expr> {
        self.nested(|p| {
            let mut left = p.and()?;
            while p.term(Kind::Or) {
                left = Expr::Or(Box::new((left, p.and()?)));
            }
            Some(left)
        })
    }

    fn and(&mut self) -> Option<Expr> {
        let mut left = self.equality()?;
        while self.term(Kind::And) {
            left = Expr::And(Box::new((left, self.equality()?)));
        }
        Some(left)
    }

    fn equality(&mut self) -> Option<Expr> {
        let mut left = self.relation()?;
        let mut at = self.last.start;
        loop {
            let operator = if self.sign(b'!') {
                if !self.sign(b'=') {
                    // Unexpected after a `!`, which the error begins with.
                    self.last = self.read;
                    return self.fail();
                }
                Compare::NotEqual
            } else if self.sign(b'=') {
                Compare::Equal
            } else {
                return Some(left);
            };
            let Some(right) = self.relation() else {
                return self.fail();
            };
            left = self.compare(operator, at, left, right)?;
            at = self.last.start;
        }
    }

    fn relation(&mut self) -> Option<Expr> {
        let mut left = self.sum()?;
        let mut at = self.last.start;
        loop {
            let operator = if self.sign(b'<') {
                if self.sign(b'=') {
                    Compare::LessOrEqual
                } else {
                    Compare::Less
                }
            } else if self.sign(b'>') {
                if self.sign(b'=') {
                    Compare::GreaterOrEqual
                } else {
                    Compare::Greater
                }
            } else {
                return Some(left);
            };
            let right = self.sum()?;
            left = self.compare(operator, at, left, right)?;
            at = self.last.start;
        }
    }

    fn compare(&mut self, operator: Compare, at: usize, left: Expr, right: Expr) -> Option<Expr> {
        match (left, right) {
            (Expr::Nodes(_), Expr::Nodes(_)) => {
                self.failure = Some(Failure::TwoNodeSets { at });
                self.fail()
            }
            (Expr::Nodes(nodes), value) => Some(Expr::AnyNode(operator, nodes, Box::new(value))),
            (value, Expr::Nodes(nodes)) => {
                Some(Expr::AnyNode(operator.reversed(), nodes, Box::new(value)))
            }
            (left, right) => Some(Expr::Compare(operator, Box::new((left, right)))),
        }
    }

    fn sum(&mut self) -> Option<Expr> {
        let mut left = self.product()?;
        loop {
            let operator = if self.sign(b'+') {
                Arithmetic::Add
            } else if self.sign(b'-') {
                Arithmetic::Subtract
            } else {
                return Some(left);
            };
            let Some(right) = self.product() else {
                return self.fail();
            };
            left = Expr::Arithmetic(operator, Box::new((left, right)));
        }
    }

    fn product(&mut self) -> Option<Expr> {
        let mut left = self.unary()?;
        loop {
            let operator = if self.sign(b'*') {
                Arithmetic::Multiply
            } else if self.term(Kind::Div) {
                Arithmetic::Divide
            } else if self.term(Kind::Mod) {
                Arithmetic::Modulo
            } else {
                return Some(left);
            };
            let Some(right) = self.unary() else {
                return self.fail();
            };
            left = Expr::Arithmetic(operator, Box::new((left, right)));
        }
    }

    fn unary(&mut self) -> Option<Expr> {
        if !self.sign(b'-') {
            return self.union();
        }
        let operand = self.nested(Self::unary)?;
        Some(Expr::Negate(Box::new(operand)))
    }

    fn union(&mut self) -> Option<Expr> {
        let mut left = self.path()?;
        while self.sign(b'|') {
            let Expr::Nodes(nodes) = left else {
                return None;
            };
            let Some(Expr::Nodes(more)) = self.path() else {
                return self.fail();
            };
            left = Expr::Nodes(Rc::new(Nodes::Union(nodes, more)));
        }
        Some(left)
    }

    fn path(&mut self) -> Option<Expr> {
        let context = self.context.clone();
        let start = context.clone().unwrap_or_else(|| Rc::new(Nodes::Root));
        self.context = Some(start);
        let found = self.relative_path() || self.absolute_path();
        let nodes = std::mem::replace(&mut self.context, context);
        if found {
            return nodes.map(Expr::Nodes);
        }
        self.path_from_value()
    }

    fn descend(&mut self) {
        self.step(Axis::Descendant { or_self: true }, None);
    }

    fn step(&mut self, axis: Axis, name: Option<String>) {
        let from = self.context.take().unwrap_or_else(|| Rc::new(Nodes::Root));
        self.context = Some(Rc::new(Nodes::Step { from, axis, name }));
    }

    fn absolute_path(&mut self) -> bool {
        if !self.sign(b'/') {
            return false;
        }
        self.context = Some(Rc::new(Nodes::Root));
        if self.sign(b'/') {
            self.descend();
            return self.relative_path();
        }
        self.relative_path();
        !self.failed
    }

    fn relative_path(&mut self) -> bool {
        if !self.whole_step() {
            return false;
        }
        while self.sign(b'/') {
            if self.sign(b'/') {
                self.descend();
            }
            if !self.whole_step() {
                self.failed = true;
                return false;
            }
        }
        true
    }

    fn whole_step(&mut self) -> bool {
        self.full_step() || self.short_step()
    }

    /// `.` or `..`
    fn short_step(&mut self) -> bool {
        if !self.sign(b'.') {
            return false;
        }
        if self.sign(b'.') {
            self.step(Axis::Parent, None);
        }
        true
    }

    /// An axis, a name, and conditions in brackets.
    fn full_step(&mut self) -> bool {
        let axis = if let Kind::Axis(axis) = self.last.kind {
            if !(self.term(Kind::Axis(axis)) && self.sign(b':') && self.sign(b':')) {
                return false;
            }
            axis
        } else if self.sign(b'@') {
            Axis::Attribute
        } else {
            Axis::Child
        };
        if !self.name_test(axis) {
            return false;
        }
        while self.sign(b'[') {
            let Some(from) = self.context.replace(Rc::new(Nodes::Current)) else {
                return false;
            };
            let Some(inner) = self.or() else {
                return false;
            };
            if !self.sign(b']') {
                return false;
            }
            let nodes = if inner.is_condition() {
                Nodes::Filter {
                    from,
                    condition: inner,
                }
            } else {
                Nodes::At {
                    from,
                    position: inner,
                }
            };
            self.context = Some(Rc::new(nodes));
        }
        true
    }

    fn name_test(&mut self, axis: Axis) -> bool {
        if self.sign(b'*') {
            self.step(axis, None);
            return true;
        }
        let start = self.last.start;
        if self.name() {
            if self.sign(b':') && !self.name() {
                return false;
            }
            let name = self.text[start..self.read.end].to_owned();
            self.step(axis, Some(name));
            return true;
        }
        // The type of the node is not looked at: `a/text()` is `a`.
        self.term(Kind::NodeType) && self.sign(b'(') && self.sign(b')')
    }

    fn name(&mut self) -> bool {
        [Kind::Name, Kind::And, Kind::Or, Kind::Mod, Kind::Div]
            .into_iter()
            .any(|kind| self.term(kind))
    }

    /// A value, or a path that begins at one.
    fn path_from_value(&mut self) -> Option<Expr> {
        let value = self.value()?;
        if !self.sign(b'/') {
            return Some(value);
        }
        let Expr::Nodes(nodes) = value else {
            self.last = self.read;
            return self.fail();
        };
        let context = self.context.replace(nodes);
        if self.sign(b'/') {
            self.descend();
        }
        let found = self.relative_path();
        let nodes = std::mem::replace(&mut self.context, context);
        if found { nodes.map(Expr::Nodes) } else { None }
    }

    fn value(&mut self) -> Option<Expr> {
        if self.sign(b'(') {
            let inner = self.or();
            if inner.is_some() && self.sign(b')') {
                return inner;
            }
        }
        if let Some(variable) = self.variable() {
            return Some(variable);
        }
        if self.term(Kind::Text) {
            let text = &self.text[self.read.start + 1..self.read.end - 1];
            return Some(Expr::Text(text.to_owned()));
        }
        if self.term(Kind::Digits) {
            return Some(self.number());
        }
        let Kind::Function(function) = self.last.kind else {
            return None;
        };
        if self.term(Kind::Function(function)) && self.sign(b'(') {
            return self.call(function);
        }
        None
    }

    fn variable(&mut self) -> Option<Expr> {
        if !self.sign(b'$') {
            return None;
        }
        let at = self.read.start;
        let is_users = self.sign(b'@');
        if !self.term(Kind::Name) {
            return None;
        }
        if is_users {
            let name = &self.text[self.read.start..self.read.end];
            return Some(Expr::Variable(name.to_owned()));
        }
        // A variable of a stored program, which there are none of.
        self.failure = Some(Failure::UnknownVariable { at });
        self.fail()
    }

    fn number(&mut self) -> Expr {
        let start = self.read.start;
        if self.sign(b'.') && self.term(Kind::Digits) {
            let digits = (self.read.end - self.read.start).min(30) as u8;
            let number = self.text[start..self.read.end].parse().unwrap_or(0.0);
            return Expr::Real(number, digits);
        }
        let digits = self.text[start..].bytes().take_while(u8::is_ascii_digit);
        let number = digits.fold(0u64, |n, digit| {
            n.saturating_mul(10).saturating_add((digit - b'0').into())
        });
        Expr::Integer(number as i64)
    }

    fn call(&mut self, function: Function) -> Option<Expr> {
        let (least, most) = FUNCTIONS
            .iter()
            .find(|f| f.1 == function)
            .map_or((0, 0), |f| (f.2, f.3));
        let mut args = Vec::new();
        while args.len() < most {
            let Some(arg) = self.or() else {
                if args.len() < least {
                    return None;
                }
                break;
            };
            args.push(arg);
            if !self.sign(b',') {
                if args.len() < least {
                    return None;
                }
                break;
            }
        }
        if !self.sign(b')') {
            return None;
        }
        let is_fit = match function {
            Function::Count | Function::Sum => matches!(args[..], [Expr::Nodes(_)]),
            // Without a node there is no position.
            Function::Last | Function::Position => self.context.is_some(),
            Function::StringLength if args.is_empty() => {
                args.push(Expr::Nodes(self.context.clone()?));
                true
            }
            _ => true,
        };
        is_fit.then_some(Expr::Call(function, args))
    }
}
