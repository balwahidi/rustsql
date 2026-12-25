//! Reads a pattern into a tree, with the syntax and the errors of ICU, whose regular expressions MySQL
//! uses.

use std::collections::HashMap;

use super::set::{Class, Item, Set};
use super::{MAX_REGEX_NESTING_DEPTH, MAX_REGEX_PATTERN_BYTES, MAX_REGEX_QUANTIFIER, RegexFlags};
use crate::error::{Span, SqlError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Assert {
    /// `^`
    StartText,
    /// `^` under the flag `m`.
    StartLine {
        unix: bool,
    },
    /// `$`: at the end or before the line end that is the last one.
    EndText {
        unix: bool,
    },
    /// `$` under the flag `m`.
    EndLine {
        unix: bool,
    },
    /// `\z`
    End,
    WordBoundary,
    NotWordBoundary,
    /// `\G`: where the match before this one ended.
    EndOfLast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Greed {
    Greedy,
    Lazy,
    /// Never gives back what it has matched.
    Possessive,
}

#[derive(Debug, Clone)]
pub(super) enum Ast {
    Empty,
    /// The second value is whether the case matters not.
    Char(char, bool),
    /// `.`
    AnyChar {
        line_ends: bool,
        unix: bool,
    },
    /// `\R`
    LineEnd,
    Set(Box<Set>),
    Assert(Assert),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
        greed: Greed,
    },
    Group(usize, Box<Ast>),
    /// `(?>...)`
    Atomic(Box<Ast>),
    /// `(?=...)`, `(?!...)`, `(?<=...)` and `(?<!...)`
    Look {
        behind: bool,
        negative: bool,
        inner: Box<Ast>,
    },
    BackReference(usize, bool),
}

/// A character of the pattern.
#[derive(Debug, Clone, Copy)]
struct Token {
    ch: char,
    /// It stands for itself: it was written as an escape or between `\Q` and `\E`.
    quoted: bool,
}

impl Token {
    fn is(self, ch: char) -> bool {
        self.ch == ch && !self.quoted
    }
}

#[derive(Debug, Clone, Copy)]
struct Mode {
    ignores_case: bool,
    multiline: bool,
    dot_matches_line_ends: bool,
    unix_lines: bool,
    /// Blanks and what follows a `#` are no part of the pattern.
    comments: bool,
}

/// Whether what was read last can be repeated.
type Repeatable = bool;

pub(super) struct Parser {
    chars: Vec<char>,
    pos: usize,
    mode: Mode,
    in_quotes: bool,
    depth: usize,
    pub(super) groups: usize,
    names: HashMap<String, usize>,
    pub(super) has_back_references: bool,
    /// The highest group that `\1` and so on refer to.
    highest_reference: usize,
    span: Option<Span>,
}

type Result<T> = std::result::Result<T, SqlError>;

impl Parser {
    pub(super) fn new(pattern: &str, flags: RegexFlags, span: Option<Span>) -> Result<Self> {
        let parser = Self {
            chars: pattern.chars().collect(),
            pos: 0,
            mode: Mode {
                ignores_case: flags.case_insensitive,
                multiline: flags.multiline,
                dot_matches_line_ends: flags.dot_matches_newline,
                unix_lines: flags.unix_lines,
                comments: false,
            },
            in_quotes: false,
            depth: 0,
            groups: 0,
            names: HashMap::new(),
            has_back_references: false,
            highest_reference: 0,
            span,
        };
        if pattern.is_empty() {
            return Err(parser.illegal_argument());
        }
        if pattern.len() > MAX_REGEX_PATTERN_BYTES {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression pattern exceeds maximum length of {MAX_REGEX_PATTERN_BYTES} bytes"
                ),
                span,
            ));
        }
        Ok(parser)
    }

    fn err(&self, errno: u16, message: &str) -> SqlError {
        let mut e = SqlError::invalid_regex(message, self.span);
        e.errno = errno;
        e
    }

    fn illegal_argument(&self) -> SqlError {
        self.err(3685, "Illegal argument to a regular expression.")
    }

    /// The character read last does not belong there.
    fn syntax(&self) -> SqlError {
        let at = self.pos.min(self.chars.len());
        self.err(
            3688,
            &format!("Syntax error in regular expression on line 1, character {at}."),
        )
    }

    fn escape_error(&self) -> SqlError {
        self.err(3689, "Unrecognized escape sequence in regular expression.")
    }

    fn unsupported(&self) -> SqlError {
        self.err(
            3690,
            "The regular expression contains a feature that is not implemented in this library version.",
        )
    }

    fn unbalanced(&self) -> SqlError {
        self.err(3691, "Mismatched parenthesis in regular expression.")
    }

    fn interval(&self) -> SqlError {
        self.err(3692, "Incorrect description of a {min,max} interval.")
    }

    fn unclosed_set(&self) -> SqlError {
        self.err(
            3696,
            "The regular expression contains an unclosed bracket expression.",
        )
    }

    fn group_name(&self) -> SqlError {
        self.err(3887, "A capture group has an invalid name.")
    }

    fn raw(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn take_raw(&mut self) -> Option<char> {
        let ch = self.raw()?;
        self.pos += 1;
        Some(ch)
    }

    fn take_raw_if(&mut self, ch: char) -> bool {
        let is = self.raw() == Some(ch);
        self.pos += usize::from(is);
        is
    }

    fn next(&mut self) -> Result<Option<Token>> {
        loop {
            let Some(ch) = self.take_raw() else {
                return Ok(None);
            };
            if self.in_quotes {
                if ch == '\\' && self.take_raw_if('E') {
                    self.in_quotes = false;
                    continue;
                }
                return Ok(Some(Token { ch, quoted: true }));
            }
            if self.mode.comments {
                if ch == '#' {
                    let ends = |c| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}');
                    while self.take_raw().is_some_and(|c| !ends(c)) {}
                    continue;
                }
                if matches!(
                    ch,
                    '\t'..='\r'
                        | ' '
                        | '\u{85}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{2028}'
                        | '\u{2029}'
                ) {
                    continue;
                }
            }
            if ch == '\\'
                && let Some(ch) = self.character_escape()?
            {
                return Ok(Some(Token { ch, quoted: true }));
            }
            return Ok(Some(Token { ch, quoted: false }));
        }
    }

    /// Reads the rest of an escape that stands for a certain character, if this is one.
    fn character_escape(&mut self) -> Result<Option<char>> {
        let Some(letter) = self.raw() else {
            return Ok(None);
        };
        let ch = match letter {
            'a' => '\x07',
            'e' => '\x1b',
            'f' => '\x0c',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'c' => {
                self.pos += 1;
                let ch = self.take_raw();
                return Ok(Some(
                    ch.map_or('c', |c| char::from((u32::from(c) & 0x1f) as u8)),
                ));
            }
            'x' | 'u' | 'U' => {
                self.pos += 1;
                let code = match letter {
                    'x' if self.take_raw_if('{') => {
                        let code = self.hexadecimal(1, 8)?;
                        if !self.take_raw_if('}') {
                            return Err(self.escape_error());
                        }
                        code
                    }
                    'x' => self.hexadecimal(1, 2)?,
                    'u' => {
                        let code = self.hexadecimal(4, 4)?;
                        let next = (self.raw(), self.chars.get(self.pos + 1));
                        if (0xd800..0xdc00).contains(&code) && next == (Some('\\'), Some(&'u')) {
                            self.pos += 2;
                            let low = self.hexadecimal(4, 4)?;
                            if !(0xdc00..0xe000).contains(&low) {
                                return Err(self.escape_error());
                            }
                            0x1_0000 + ((code - 0xd800) << 10) + (low - 0xdc00)
                        } else {
                            code
                        }
                    }
                    _ => self.hexadecimal(8, 8)?,
                };
                return char::from_u32(code)
                    .map(Some)
                    .ok_or_else(|| self.escape_error());
            }
            '0' => {
                self.pos += 1;
                let mut code = 0;
                for digits in 0..3 {
                    let digit = self.raw().and_then(|c| c.to_digit(8));
                    let Some(digit) = digit else {
                        if digits == 0 {
                            return Err(self.escape_error());
                        }
                        break;
                    };
                    if code * 8 + digit <= 255 {
                        code = code * 8 + digit;
                        self.pos += 1;
                    }
                }
                return Ok(char::from_u32(code));
            }
            _ => return Ok(None),
        };
        self.pos += 1;
        Ok(Some(ch))
    }

    fn hexadecimal(&mut self, least: usize, most: usize) -> Result<u32> {
        let mut code = 0_u32;
        for digits in 0..most {
            let Some(digit) = self.raw().and_then(|c| c.to_digit(16)) else {
                if digits < least {
                    return Err(self.escape_error());
                }
                break;
            };
            code = code << 4 | digit;
            self.pos += 1;
        }
        Ok(code)
    }

    pub(super) fn parse(&mut self) -> Result<Ast> {
        let (ast, closed) = self.alternatives()?;
        if closed {
            return Err(self.unbalanced());
        }
        if self.highest_reference > self.groups {
            return Err(self.err(3694, "Invalid back-reference in regular expression."));
        }
        Ok(ast)
    }

    /// Reads up to a `)` or to the end; the second value is whether there was a `)`.
    fn alternatives(&mut self) -> Result<(Ast, bool)> {
        let mut branches = Vec::new();
        let mut items: Vec<Ast> = Vec::new();
        let mut can_repeat = false;
        let closed = loop {
            let Some(token) = self.next()? else {
                break false;
            };
            if token.is(')') {
                break true;
            }
            if token.is('|') {
                branches.push(concat(&mut items));
                can_repeat = false;
                continue;
            }
            if can_repeat
                && !token.quoted
                && let Some((min, max)) = self.quantifier(token.ch)?
            {
                let greed = if self.raw() == Some('?') {
                    self.pos += 1;
                    Greed::Lazy
                } else if self.raw() == Some('+') {
                    self.pos += 1;
                    Greed::Possessive
                } else {
                    Greed::Greedy
                };
                let inner = Box::new(items.pop().unwrap_or(Ast::Empty));
                items.push(Ast::Repeat {
                    inner,
                    min,
                    max,
                    greed,
                });
                can_repeat = false;
                continue;
            }
            if let Some((item, repeatable)) = self.term(token)? {
                if !matches!(item, Ast::Empty) {
                    items.push(item);
                }
                can_repeat = repeatable;
            }
        };
        branches.push(concat(&mut items));
        let ast = if branches.len() == 1 {
            branches.swap_remove(0)
        } else {
            Ast::Alt(branches)
        };
        Ok((ast, closed))
    }

    fn quantifier(&mut self, ch: char) -> Result<Option<(usize, Option<usize>)>> {
        Ok(Some(match ch {
            '*' => (0, None),
            '+' => (1, None),
            '?' => (0, Some(1)),
            '{' => self.bounds()?,
            _ => return Ok(None),
        }))
    }

    /// Reads `m}`, `m,}` or `m,n}`.
    fn bounds(&mut self) -> Result<(usize, Option<usize>)> {
        let Some(min) = self.number()? else {
            return Err(self.interval());
        };
        let max = if self.take_raw_if(',') {
            self.number()?
        } else {
            Some(min)
        };
        if !self.take_raw_if('}') {
            return Err(self.interval());
        }
        if max.is_some_and(|max| max < min) {
            return Err(self.err(
                3693,
                "The maximum is less than the minumum in a {min,max} interval.",
            ));
        }
        if min.max(max.unwrap_or(0)) > MAX_REGEX_QUANTIFIER {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression repetition count exceeds maximum {MAX_REGEX_QUANTIFIER}"
                ),
                self.span,
            ));
        }
        Ok((min, max))
    }

    fn number(&mut self) -> Result<Option<usize>> {
        let mut number = None;
        while let Some(digit) = self.raw().and_then(|c| c.to_digit(10)) {
            self.pos += 1;
            let next = number
                .unwrap_or(0_usize)
                .checked_mul(10)
                .and_then(|n| n.checked_add(digit as usize))
                .filter(|&n| i32::try_from(n).is_ok());
            number =
                Some(next.ok_or_else(|| {
                    self.err(3692, "Incorrect description of a {min,max} interval.")
                })?);
        }
        Ok(number)
    }

    fn literal(&self, ch: char) -> Ast {
        Ast::Char(ch, self.mode.ignores_case)
    }

    /// Reads what begins with `token`; `None` if that is only a comment.
    fn term(&mut self, token: Token) -> Result<Option<(Ast, Repeatable)>> {
        if token.quoted {
            return Ok(Some((self.literal(token.ch), true)));
        }
        let mode = self.mode;
        Ok(Some(match token.ch {
            '*' | '+' | '?' | '{' | '}' => return Err(self.syntax()),
            '.' => (
                Ast::AnyChar {
                    line_ends: mode.dot_matches_line_ends,
                    unix: mode.unix_lines,
                },
                true,
            ),
            '^' => {
                let unix = mode.unix_lines;
                let kind = if mode.multiline {
                    Assert::StartLine { unix }
                } else {
                    Assert::StartText
                };
                (Ast::Assert(kind), true)
            }
            '$' => {
                let unix = mode.unix_lines;
                let kind = if mode.multiline {
                    Assert::EndLine { unix }
                } else {
                    Assert::EndText { unix }
                };
                (Ast::Assert(kind), true)
            }
            '(' => return self.group(),
            '[' => (self.set(0)?, true),
            '\\' => return self.escape(),
            ch => (self.literal(ch), true),
        }))
    }

    /// Reads the rest of what begins with `(`.
    fn group(&mut self) -> Result<Option<(Ast, Repeatable)>> {
        enum Kind {
            Capturing,
            Plain,
            Atomic,
            Look { behind: bool, negative: bool },
        }
        let mut mode = self.mode;
        let kind = if self.take_raw_if('?') {
            let look = |behind, negative| Kind::Look { behind, negative };
            match self.take_raw() {
                Some(':') => Kind::Plain,
                Some('>') => Kind::Atomic,
                Some('=') => look(false, false),
                Some('!') => look(false, true),
                Some('#') => {
                    while let Some(ch) = self.take_raw() {
                        if ch == ')' {
                            return Ok(None);
                        }
                    }
                    return Err(self.unbalanced());
                }
                Some('<') => match self.take_raw() {
                    Some('=') => look(true, false),
                    Some('!') => look(true, true),
                    Some(ch) if ch.is_ascii_alphabetic() => {
                        self.pos -= 1;
                        let name = self.name()?;
                        if self.names.insert(name, self.groups + 1).is_some() {
                            return Err(self.group_name());
                        }
                        Kind::Capturing
                    }
                    _ => return Err(self.syntax()),
                },
                Some(first) => {
                    let mut on = true;
                    let mut flag = Some(first);
                    loop {
                        match flag {
                            Some('i') => mode.ignores_case = on,
                            Some('m') => mode.multiline = on,
                            Some('s') => mode.dot_matches_line_ends = on,
                            Some('d') => mode.unix_lines = on,
                            Some('x') => mode.comments = on,
                            Some('w') => return Err(self.unsupported()),
                            Some('-') => on = false,
                            Some(':') if first != ':' => break,
                            Some(')') if first != ')' => {
                                self.mode = mode;
                                return Ok(Some((Ast::Empty, false)));
                            }
                            _ => return Err(self.syntax()),
                        }
                        flag = self.take_raw();
                    }
                    Kind::Plain
                }
                None => return Err(self.syntax()),
            }
        } else {
            Kind::Capturing
        };
        if self.depth >= MAX_REGEX_NESTING_DEPTH {
            return Err(SqlError::regex_too_deep(MAX_REGEX_NESTING_DEPTH, self.span));
        }
        if matches!(kind, Kind::Capturing) {
            self.groups += 1;
        }
        let number = self.groups;
        let outside = std::mem::replace(&mut self.mode, mode);
        self.depth += 1;
        let (inner, closed) = self.alternatives()?;
        self.depth -= 1;
        self.mode = outside;
        if !closed {
            return Err(self.unbalanced());
        }
        let inner = Box::new(inner);
        Ok(Some(match kind {
            Kind::Capturing => (Ast::Group(number, inner), true),
            // The next term does not go on with a literal in it.
            Kind::Plain => (Ast::Concat(vec![*inner]), true),
            Kind::Atomic => (Ast::Atomic(inner), true),
            Kind::Look { behind, negative } => {
                if behind && inner.length().1.is_none() {
                    return Err(self.err(
                        3695,
                        "The look-behind assertion exceeds the limit in regular expression.",
                    ));
                }
                let look = Ast::Look {
                    behind,
                    negative,
                    inner,
                };
                (look, false)
            }
        }))
    }

    /// Reads a name and the `>` after it.
    fn name(&mut self) -> Result<String> {
        let mut name = String::new();
        loop {
            match self.take_raw() {
                Some('>') if !name.is_empty() => return Ok(name),
                Some(ch) if ch.is_ascii_alphabetic() || ch.is_ascii_digit() && !name.is_empty() => {
                    name.push(ch);
                }
                _ => return Err(self.group_name()),
            }
        }
    }

    /// Reads the rest of an escape that is more than a character.
    fn escape(&mut self) -> Result<Option<(Ast, Repeatable)>> {
        let Some(letter) = self.take_raw() else {
            return Err(self.escape_error());
        };
        let assert = |kind| Some((Ast::Assert(kind), false));
        Ok(match letter {
            'A' => assert(Assert::StartText),
            // This one also stops before a carriage return with `u`.
            'Z' => assert(Assert::EndText { unix: false }),
            'z' => assert(Assert::End),
            'G' => assert(Assert::EndOfLast),
            'b' => assert(Assert::WordBoundary),
            'B' => assert(Assert::NotWordBoundary),
            'Q' => {
                self.in_quotes = true;
                Some((Ast::Empty, false))
            }
            'R' => Some((Ast::LineEnd, true)),
            'X' | 'N' => return Err(self.unsupported()),
            'p' | 'P' => {
                let class = self.property(letter == 'P')?;
                Some((self.set_of(class), true))
            }
            'k' => {
                if !self.take_raw_if('<') {
                    return Err(self.group_name());
                }
                let name = self.name()?;
                let Some(&number) = self.names.get(&name) else {
                    return Err(self.group_name());
                };
                self.has_back_references = true;
                let ignores_case = self.mode.ignores_case;
                Some((Ast::BackReference(number, ignores_case), true))
            }
            '1'..='9' => {
                let mut number = letter as usize - '0' as usize;
                // More digits belong to the number while there may be such a group.
                while number < self.groups
                    && let Some(digit) = self.raw().and_then(|c| c.to_digit(10))
                {
                    number = number * 10 + digit as usize;
                    self.pos += 1;
                }
                self.has_back_references = true;
                self.highest_reference = self.highest_reference.max(number);
                let ignores_case = self.mode.ignores_case;
                Some((Ast::BackReference(number, ignores_case), true))
            }
            _ => Some(match Class::of_escape(letter) {
                Some(class) => (Ast::Set(Box::new(Set::of(class, false))), true),
                None => (self.literal(letter), true),
            }),
        })
    }

    fn set_of(&self, class: Class) -> Ast {
        Ast::Set(Box::new(Set::of(class, self.mode.ignores_case)))
    }

    /// Reads the `{name}` of `\p{name}`.
    fn property(&mut self, negated: bool) -> Result<Class> {
        if !self.take_raw_if('{') {
            return Err(self.illegal_argument());
        }
        let mut name = String::new();
        loop {
            match self.take_raw() {
                Some('}') => break,
                Some(ch) => name.push(ch),
                None => return Err(self.illegal_argument()),
            }
        }
        let class = Class::named(&name).ok_or_else(|| self.illegal_argument())?;
        Ok(if negated { class.not() } else { class })
    }

    /// Reads `:name:]` after a `[`, if that is there.
    fn posix_class(&mut self) -> Result<Option<Class>> {
        if self.raw() != Some(':') {
            return Ok(None);
        }
        let rest = &self.chars[self.pos + 1..];
        let Some(length) = rest
            .iter()
            .position(|c| matches!(c, ':' | ']' | '[' | '\\'))
        else {
            return Ok(None);
        };
        if rest[length] != ':' || rest.get(length + 1) != Some(&']') {
            return Ok(None);
        }
        let name: String = rest[..length].iter().collect();
        self.pos += length + 3;
        Class::named(&name)
            .map(Some)
            .ok_or_else(|| self.illegal_argument())
    }

    /// Reads the rest of what begins with `[`.
    fn set(&mut self, depth: usize) -> Result<Ast> {
        if let Some(class) = self.posix_class()? {
            return Ok(self.set_of(class));
        }
        Ok(Ast::Set(Box::new(self.set_items(depth)?)))
    }

    fn nested_set(&mut self, depth: usize) -> Result<Item> {
        if depth >= MAX_REGEX_NESTING_DEPTH {
            return Err(SqlError::regex_too_deep(MAX_REGEX_NESTING_DEPTH, self.span));
        }
        Ok(match self.posix_class()? {
            Some(class) => Item::Class(class),
            None => Item::Set(self.set_items(depth + 1)?),
        })
    }

    fn set_items(&mut self, depth: usize) -> Result<Set> {
        /// What was read last.
        #[derive(Clone, Copy, PartialEq)]
        enum Last {
            Nothing,
            Operator,
            Char(char),
            Other,
        }
        let negated = self.take_raw_if('^');
        let mut items: Vec<Item> = Vec::new();
        // What `&&` or `--` has on its left side, and whether it is `&&`.
        let mut left: Option<(Vec<Item>, bool)> = None;
        let mut last = Last::Nothing;
        let mut is_first = true;
        let finish = |left: Option<(Vec<Item>, bool)>, items: Vec<Item>| match left {
            None => items,
            Some((left, true)) => vec![Item::And(left, items)],
            Some((left, false)) => vec![Item::Without(left, items)],
        };
        loop {
            let Some(token) = self.next()? else {
                return Err(self.unclosed_set());
            };
            let was_first = std::mem::replace(&mut is_first, false);
            let ch = token.ch;
            if token.quoted {
                items.push(Item::Range(ch, ch));
                last = Last::Char(ch);
                continue;
            }
            match ch {
                ']' if !was_first => break,
                '[' => {
                    items.push(self.nested_set(depth)?);
                    last = Last::Other;
                }
                '\\' => {
                    let Some(letter) = self.take_raw() else {
                        return Err(self.escape_error());
                    };
                    if matches!(letter, 'p' | 'P') {
                        let class = self.property(letter == 'P')?;
                        items.push(Item::Class(class));
                        last = Last::Other;
                    } else if letter == 'N' {
                        return Err(self.unsupported());
                    } else if let Some(class) = Class::of_escape(letter) {
                        items.push(Item::Class(class));
                        last = Last::Other;
                    } else {
                        items.push(Item::Range(letter, letter));
                        last = Last::Char(letter);
                    }
                }
                '-' | '&' if matches!(last, Last::Nothing) => {
                    if self.raw() == Some(ch) {
                        self.pos += 1;
                        return Err(self.syntax());
                    }
                    items.push(Item::Range(ch, ch));
                    last = Last::Char(ch);
                }
                '-' | '&' if last != Last::Operator && self.raw() == Some('[') => {
                    self.pos += 1;
                    let right = vec![self.nested_set(depth)?];
                    let all = std::mem::take(&mut items);
                    items.push(if ch == '&' {
                        Item::And(all, right)
                    } else {
                        Item::Without(all, right)
                    });
                    last = Last::Other;
                }
                '-' | '&' if last != Last::Operator && self.raw() == Some(ch) => {
                    self.pos += 1;
                    let all = finish(left.take(), std::mem::take(&mut items));
                    left = Some((all, ch == '&'));
                    last = Last::Operator;
                }
                '-' if let Last::Char(first) = last
                    && self.raw() != Some(']') =>
                {
                    let end = match self.next()? {
                        None => return Err(self.unclosed_set()),
                        Some(end) if end.is('\\') => match self.take_raw() {
                            None => return Err(self.escape_error()),
                            Some(letter) if let Some(class) = Class::of_escape(letter) => {
                                items.push(Item::Range('-', '-'));
                                items.push(Item::Class(class));
                                last = Last::Other;
                                continue;
                            }
                            Some(letter) => letter,
                        },
                        Some(end) => end.ch,
                    };
                    if end < first {
                        return Err(self.err(
                            3697,
                            "The regular expression contains an [x-y] character range where x comes after y.",
                        ));
                    }
                    items.push(Item::Range(first, end));
                    last = Last::Other;
                }
                _ => {
                    items.push(Item::Range(ch, ch));
                    last = Last::Char(ch);
                }
            }
        }
        let items = finish(left, items);
        Ok(Set::new(items, negated, self.mode.ignores_case))
    }
}

fn concat(items: &mut Vec<Ast>) -> Ast {
    match items.len() {
        0 => Ast::Empty,
        1 => items.swap_remove(0),
        _ => Ast::Concat(std::mem::take(items)),
    }
}

impl Ast {
    /// The fewest and the most characters that this can match; `None` if there is no limit.
    pub(super) fn length(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty | Self::Assert(_) | Self::Look { .. } => (0, Some(0)),
            Self::Char(..) | Self::Set(_) => (1, Some(1)),
            Self::AnyChar { line_ends, unix } => (1, Some(1 + usize::from(*line_ends && !unix))),
            Self::LineEnd => (1, Some(2)),
            Self::Concat(items) => items.iter().fold((0, Some(0)), |(min, max), item| {
                let (least, most) = item.length();
                let max = max
                    .zip(most)
                    .and_then(|(a, b): (usize, _)| a.checked_add(b));
                (min.saturating_add(least), max)
            }),
            Self::Alt(branches) => branches
                .iter()
                .map(Self::length)
                .reduce(|(a, b), (c, d)| (a.min(c), b.zip(d).map(|(b, d)| b.max(d))))
                .unwrap_or((0, Some(0))),
            Self::Repeat {
                inner, min, max, ..
            } => {
                let (least, most) = inner.length();
                let max = max.zip(most).and_then(|(times, n)| n.checked_mul(times));
                (least.saturating_mul(*min), max)
            }
            Self::Group(_, inner) | Self::Atomic(inner) => inner.length(),
            Self::BackReference(..) => (0, None),
        }
    }

    /// Whether this can match without reading a character.
    pub(super) fn may_be_empty(&self) -> bool {
        self.length().0 == 0
    }
}
