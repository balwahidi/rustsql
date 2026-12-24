//! Linear-time, ReDoS-safe, zero-dependency Thompson NFA regular expression engine
//! for MySQL 8.4 `REGEXP`, `RLIKE`, `NOT REGEXP`, and `REGEXP_LIKE(expr, pat [, match_type])`.
//!
//! Worst-case matching complexity is strictly `O(text_chars * nfa_states)` with bounded pattern
//! length, nesting depth, repetition counts, and total NFA states — completely immune to
//! catastrophic backtracking (ReDoS).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::error::{Span, SqlError};
use crate::fast_hash::FastMap;

/// Maximum allowed regex pattern length in bytes.
pub const MAX_REGEX_PATTERN_BYTES: usize = 8_192;
/// Maximum allowed parenthesized group nesting depth.
pub const MAX_REGEX_NESTING_DEPTH: usize = 99;
/// Maximum repetition bound in `{m}`, `{m,}`, `{m,n}`.
pub const MAX_REGEX_QUANTIFIER: usize = 1_000;
/// Maximum number of compiled NFA instructions.
pub const MAX_REGEX_STATES: usize = 4_096;
/// Maximum compilation AST-expansion work steps (blocks zero-state nested repetition DoS).
pub const MAX_REGEX_COMPILE_STEPS: usize = 16_384;

/// Most groups whose positions are recorded.
const MAX_CAPTURE_GROUPS: usize = 32;

/// A search did more work than it is allowed.
#[derive(Debug)]
pub(crate) struct RegexTimeout;

/// Match mode flags parsed from MySQL `REGEXP_LIKE` `match_type` (or connection collation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexFlags {
    pub case_insensitive: bool,
    pub multiline: bool,
    pub dot_matches_newline: bool,
}

impl RegexFlags {
    pub fn from_collation_and_match_type(
        default_case_insensitive: bool,
        match_type: Option<&str>,
        span: Option<Span>,
    ) -> Result<Self, SqlError> {
        let mut flags = Self {
            case_insensitive: default_case_insensitive,
            multiline: false,
            dot_matches_newline: false,
        };
        if let Some(mt) = match_type {
            for ch in mt.chars() {
                match ch {
                    'c' => flags.case_insensitive = false,
                    'i' => flags.case_insensitive = true,
                    'm' => flags.multiline = true,
                    'n' => flags.dot_matches_newline = true,
                    'u' => {
                        // Unix-only line endings (`\n`) — already our line-ending convention.
                    }
                    other => {
                        return Err(SqlError::invalid_regex(
                            format!(
                                "Illegal argument '{other}' in match_type for regular expression"
                            ),
                            span,
                        ));
                    }
                }
            }
        }
        Ok(flags)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
    Posix(PosixClass),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixClass {
    Alpha,
    Digit,
    Alnum,
    Space,
    Blank,
    Upper,
    Lower,
    XDigit,
    Punct,
    Print,
    Graph,
    Cntrl,
    Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CharClass {
    negated: bool,
    items: Vec<ClassItem>,
}

impl CharClass {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        let mut hit = false;
        for item in &self.items {
            if match_class_item(item, ch, case_insensitive) {
                hit = true;
                break;
            }
        }
        if self.negated { !hit } else { hit }
    }
}

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

#[inline]
fn is_regex_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C')
}

#[inline]
fn toggle_ascii_case(ch: char) -> char {
    if ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else if ch.is_ascii_uppercase() {
        ch.to_ascii_lowercase()
    } else {
        ch
    }
}

#[inline]
fn chars_eq(a: char, b: char, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    if a == b {
        return true;
    }
    a.to_lowercase().eq(b.to_lowercase())
}

fn match_posix(class: PosixClass, ch: char, case_insensitive: bool) -> bool {
    match class {
        PosixClass::Alpha => ch.is_ascii_alphabetic(),
        PosixClass::Digit => ch.is_ascii_digit(),
        PosixClass::Alnum => ch.is_ascii_alphanumeric(),
        PosixClass::Space => is_regex_space(ch),
        PosixClass::Blank => matches!(ch, ' ' | '\t'),
        PosixClass::Upper => {
            if case_insensitive {
                ch.is_ascii_alphabetic()
            } else {
                ch.is_ascii_uppercase()
            }
        }
        PosixClass::Lower => {
            if case_insensitive {
                ch.is_ascii_alphabetic()
            } else {
                ch.is_ascii_lowercase()
            }
        }
        PosixClass::XDigit => ch.is_ascii_hexdigit(),
        PosixClass::Punct => ch.is_ascii_punctuation(),
        PosixClass::Print => ch.is_ascii_graphic() || ch == ' ',
        PosixClass::Graph => ch.is_ascii_graphic(),
        PosixClass::Cntrl => ch.is_ascii_control(),
        PosixClass::Word => is_word_char(ch),
    }
}

fn match_class_item(item: &ClassItem, ch: char, case_insensitive: bool) -> bool {
    match item {
        ClassItem::Range(lo, hi) => {
            if ch >= *lo && ch <= *hi {
                return true;
            }
            if case_insensitive {
                if ch.is_ascii_alphabetic() {
                    let flipped = toggle_ascii_case(ch);
                    if flipped >= *lo && flipped <= *hi {
                        return true;
                    }
                } else if lo == hi {
                    return chars_eq(*lo, ch, true);
                }
            }
            false
        }
        ClassItem::Digit => ch.is_ascii_digit(),
        ClassItem::NotDigit => !ch.is_ascii_digit(),
        ClassItem::Word => is_word_char(ch),
        ClassItem::NotWord => !is_word_char(ch),
        ClassItem::Space => is_regex_space(ch),
        ClassItem::NotSpace => !is_regex_space(ch),
        ClassItem::Posix(p) => match_posix(*p, ch, case_insensitive),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertKind {
    StartText,
    EndText,
    StartLine,
    EndLine,
    WordBoundary,
    NotWordBoundary,
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    Literal(char),
    AnyChar,
    Class(CharClass),
    Assert(AssertKind),
    Concat(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    Repeat {
        inner: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
    /// A capturing group, numbered from 1.
    Group(usize, Box<RegexAst>),
}

struct RegexParser<'a> {
    chars: Vec<char>,
    pos: usize,
    flags: RegexFlags,
    depth: usize,
    groups: usize,
    span: Option<Span>,
    _marker: std::marker::PhantomData<&'a str>,
}

impl<'a> RegexParser<'a> {
    fn new(pattern: &'a str, flags: RegexFlags, span: Option<Span>) -> Result<Self, SqlError> {
        if pattern.is_empty() {
            return Err(SqlError::invalid_regex(
                "Illegal argument to a regular expression: empty pattern",
                span,
            ));
        }
        if pattern.len() > MAX_REGEX_PATTERN_BYTES {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression pattern exceeds maximum length of {MAX_REGEX_PATTERN_BYTES} bytes"
                ),
                span,
            ));
        }
        Ok(Self {
            chars: pattern.chars().collect(),
            pos: 0,
            flags,
            depth: 0,
            groups: 0,
            span,
            _marker: std::marker::PhantomData,
        })
    }

    fn err(&self, msg: impl Into<String>) -> SqlError {
        SqlError::invalid_regex(msg, self.span)
    }

    fn unbalanced(&self) -> SqlError {
        let mut e = self.err("Mismatched parenthesis in regular expression.");
        e.errno = 3691;
        e
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = *self.chars.get(self.pos)?;
        self.pos += 1;
        Some(ch)
    }

    fn parse(&mut self) -> Result<RegexAst, SqlError> {
        let ast = self.parse_alt()?;
        if self.peek() == Some(')') {
            return Err(self.unbalanced());
        }
        if let Some(ch) = self.peek() {
            return Err(self.err(format!(
                "Syntax error in regular expression: unexpected '{ch}'"
            )));
        }
        Ok(ast)
    }

    fn parse_alt(&mut self) -> Result<RegexAst, SqlError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("single branch"))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<RegexAst, SqlError> {
        let mut items = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == ')' || ch == '|' {
                break;
            }
            items.push(self.parse_quantified()?);
        }
        match items.len() {
            0 => Ok(RegexAst::Empty),
            1 => Ok(items.pop().expect("single item")),
            _ => Ok(RegexAst::Concat(items)),
        }
    }

    fn parse_quantified(&mut self) -> Result<RegexAst, SqlError> {
        let atom = self.parse_atom()?;
        let mut node = atom;
        if let Some(ch) = self.peek() {
            let quant = match ch {
                '*' => {
                    self.bump();
                    Some((0usize, None))
                }
                '+' => {
                    self.bump();
                    Some((1usize, None))
                }
                '?' => {
                    self.bump();
                    Some((0usize, Some(1usize)))
                }
                '{' => Some(self.parse_brace_quantifier()?),
                _ => None,
            };
            if let Some((min, max)) = quant {
                if matches!(node, RegexAst::Assert(_) | RegexAst::Empty) {
                    return Err(self.err("Nothing to repeat in regular expression"));
                }
                // A non-greedy `?` changes what matches, not whether something does.
                let lazy = self.peek() == Some('?');
                if lazy {
                    self.bump();
                }
                // Reject stacked unparenthesized quantifiers like `a**`, `a++`, `a+*`.
                if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                    return Err(self.err("Invalid repeated quantifier in regular expression"));
                }
                node = RegexAst::Repeat {
                    inner: Box::new(node),
                    min,
                    max,
                    lazy,
                };
            }
        }
        Ok(node)
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), SqlError> {
        self.bump(); // '{'
        let min = self.parse_uint()?;
        if min > MAX_REGEX_QUANTIFIER {
            return Err(self.err(format!(
                "Regular expression repetition count exceeds maximum {MAX_REGEX_QUANTIFIER}"
            )));
        }
        match self.peek() {
            Some('}') => {
                self.bump();
                Ok((min, Some(min)))
            }
            Some(',') => {
                self.bump();
                if self.peek() == Some('}') {
                    self.bump();
                    Ok((min, None))
                } else {
                    let max = self.parse_uint()?;
                    if max > MAX_REGEX_QUANTIFIER {
                        return Err(self.err(format!(
                            "Regular expression repetition count exceeds maximum {MAX_REGEX_QUANTIFIER}"
                        )));
                    }
                    if max < min {
                        return Err(self.err("Incorrect description of a {min,max} interval"));
                    }
                    if self.bump() != Some('}') {
                        return Err(self.err("Unclosed '{' quantifier in regular expression"));
                    }
                    Ok((min, Some(max)))
                }
            }
            _ => Err(self.err("Incorrect description of a {min,max} interval")),
        }
    }

    fn parse_uint(&mut self) -> Result<usize, SqlError> {
        let mut val: usize = 0;
        let mut saw_digit = false;
        while let Some(c) = self.peek() {
            if let Some(d) = c.to_digit(10) {
                saw_digit = true;
                self.bump();
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d as usize))
                    .ok_or_else(|| self.err("Regular expression repetition count overflow"))?;
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(self.err("Incorrect description of a {min,max} interval"));
        }
        Ok(val)
    }

    fn parse_atom(&mut self) -> Result<RegexAst, SqlError> {
        let ch = self
            .bump()
            .ok_or_else(|| self.err("Unexpected end of regular expression"))?;
        match ch {
            '*' | '+' | '?' | '{' | '}' => Err(self.err(format!(
                "Syntax error in regular expression: unexpected quantifier '{ch}'"
            ))),
            '.' => Ok(RegexAst::AnyChar),
            '^' => Ok(RegexAst::Assert(if self.flags.multiline {
                AssertKind::StartLine
            } else {
                AssertKind::StartText
            })),
            '$' => Ok(RegexAst::Assert(if self.flags.multiline {
                AssertKind::EndLine
            } else {
                AssertKind::EndText
            })),
            '(' => {
                if self.depth >= MAX_REGEX_NESTING_DEPTH {
                    return Err(SqlError::regex_too_deep(MAX_REGEX_NESTING_DEPTH, self.span));
                }
                self.depth += 1;
                // Support non-capturing group `(?:...)`.
                let mut group = None;
                if self.peek() == Some('?') {
                    if self.chars.get(self.pos + 1) == Some(&':') {
                        self.pos += 2;
                    } else {
                        return Err(
                            self.err("Unsupported group modifier '(?...)' in regular expression")
                        );
                    }
                } else {
                    self.groups += 1;
                    group = Some(self.groups);
                }
                let inner = self.parse_alt();
                self.depth -= 1;
                let inner = inner?;
                if self.bump() != Some(')') {
                    return Err(self.unbalanced());
                }
                Ok(match group {
                    Some(n) => RegexAst::Group(n, Box::new(inner)),
                    None => inner,
                })
            }
            '[' => self.parse_char_class(),
            '\\' => self.parse_escape(),
            other => Ok(RegexAst::Literal(other)),
        }
    }

    fn parse_escape(&mut self) -> Result<RegexAst, SqlError> {
        let ch = self
            .bump()
            .ok_or_else(|| self.err("Trailing backslash in regular expression"))?;
        match ch {
            'd' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::Digit],
            })),
            'D' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::NotDigit],
            })),
            'w' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::Word],
            })),
            'W' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::NotWord],
            })),
            's' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::Space],
            })),
            'S' => Ok(RegexAst::Class(CharClass {
                negated: false,
                items: vec![ClassItem::NotSpace],
            })),
            'b' => Ok(RegexAst::Assert(AssertKind::WordBoundary)),
            'B' => Ok(RegexAst::Assert(AssertKind::NotWordBoundary)),
            'n' => Ok(RegexAst::Literal('\n')),
            'r' => Ok(RegexAst::Literal('\r')),
            't' => Ok(RegexAst::Literal('\t')),
            'f' => Ok(RegexAst::Literal('\x0C')),
            'v' => Ok(RegexAst::Literal('\x0B')),
            other => Ok(RegexAst::Literal(other)),
        }
    }

    fn parse_char_class(&mut self) -> Result<RegexAst, SqlError> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(ch) = self.peek() else {
                return Err(self.err("Missing closing ']' in character class"));
            };
            if ch == ']' && !first {
                self.bump();
                break;
            }
            first = false;

            // Check for POSIX bracket expression `[:name:]`.
            if ch == '['
                && self.chars.get(self.pos + 1) == Some(&':')
                && let Some(posix) = self.try_parse_posix_class()?
            {
                items.push(ClassItem::Posix(posix));
                continue;
            }

            let item_or_char = self.parse_class_atom()?;
            match item_or_char {
                ClassAtom::Item(item) => {
                    items.push(item);
                }
                ClassAtom::Char(start_ch) => {
                    if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                        self.bump(); // '-'
                        match self.parse_class_atom()? {
                            ClassAtom::Char(end_ch) => {
                                if end_ch < start_ch {
                                    return Err(self.err(format!(
                                        "Invalid character range '{start_ch}-{end_ch}' in regular expression"
                                    )));
                                }
                                items.push(ClassItem::Range(start_ch, end_ch));
                            }
                            ClassAtom::Item(_) => {
                                return Err(self.err(
                                    "Invalid character class range endpoint in regular expression",
                                ));
                            }
                        }
                    } else {
                        items.push(ClassItem::Range(start_ch, start_ch));
                    }
                }
            }
        }
        Ok(RegexAst::Class(CharClass { negated, items }))
    }

    fn try_parse_posix_class(&mut self) -> Result<Option<PosixClass>, SqlError> {
        let start = self.pos;
        // Skip `[:`
        let mut p = start + 2;
        let mut name = String::new();
        while p < self.chars.len() {
            if self.chars[p] == ':' && self.chars.get(p + 1) == Some(&']') {
                let posix = match name.as_str() {
                    "alpha" => PosixClass::Alpha,
                    "digit" => PosixClass::Digit,
                    "alnum" => PosixClass::Alnum,
                    "space" => PosixClass::Space,
                    "blank" => PosixClass::Blank,
                    "upper" => PosixClass::Upper,
                    "lower" => PosixClass::Lower,
                    "xdigit" => PosixClass::XDigit,
                    "punct" => PosixClass::Punct,
                    "print" => PosixClass::Print,
                    "graph" => PosixClass::Graph,
                    "cntrl" => PosixClass::Cntrl,
                    "word" => PosixClass::Word,
                    _ => {
                        return Err(self.err(format!(
                            "Unknown POSIX character class '[:{name}:]' in regular expression"
                        )));
                    }
                };
                self.pos = p + 2;
                return Ok(Some(posix));
            }
            if !self.chars[p].is_ascii_alphabetic() {
                return Ok(None);
            }
            name.push(self.chars[p]);
            p += 1;
        }
        Ok(None)
    }

    fn parse_class_atom(&mut self) -> Result<ClassAtom, SqlError> {
        let ch = self
            .bump()
            .ok_or_else(|| self.err("Missing closing ']' in character class"))?;
        if ch == '\\' {
            let esc = self
                .bump()
                .ok_or_else(|| self.err("Trailing backslash in character class"))?;
            Ok(match esc {
                'd' => ClassAtom::Item(ClassItem::Digit),
                'D' => ClassAtom::Item(ClassItem::NotDigit),
                'w' => ClassAtom::Item(ClassItem::Word),
                'W' => ClassAtom::Item(ClassItem::NotWord),
                's' => ClassAtom::Item(ClassItem::Space),
                'S' => ClassAtom::Item(ClassItem::NotSpace),
                'n' => ClassAtom::Char('\n'),
                'r' => ClassAtom::Char('\r'),
                't' => ClassAtom::Char('\t'),
                'f' => ClassAtom::Char('\x0C'),
                'v' => ClassAtom::Char('\x0B'),
                other => ClassAtom::Char(other),
            })
        } else {
            Ok(ClassAtom::Char(ch))
        }
    }
}

enum ClassAtom {
    Char(char),
    Item(ClassItem),
}

#[derive(Debug, Clone)]
enum Inst {
    Char(char),
    AnyChar,
    Class(CharClass),
    Assert(AssertKind),
    Jump(usize),
    Split(usize, usize),
    /// Records the position in a capture slot.
    Save(usize),
    Match,
}

/// Compiled linear-time Thompson NFA regular expression.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    insts: Vec<Inst>,
    flags: RegexFlags,
    /// What [`Self::is_match`] has learned so far.
    known: RefCell<KnownSets>,
    /// Capturing groups, counted only if their positions are wanted.
    groups: usize,
}

impl CompiledRegex {
    pub fn compile(pattern: &str, flags: RegexFlags, span: Option<Span>) -> Result<Self, SqlError> {
        Self::build(pattern, flags, span, false)
    }

    fn build(
        pattern: &str,
        flags: RegexFlags,
        span: Option<Span>,
        captures: bool,
    ) -> Result<Self, SqlError> {
        let mut parser = RegexParser::new(pattern, flags, span)?;
        let ast = parser.parse()?;
        let mut compiler = NfaCompiler {
            insts: Vec::with_capacity(32),
            steps: 0,
            span,
            captures,
        };
        compiler.emit_ast(&ast)?;
        compiler.push(Inst::Match)?;
        let has = |test: fn(&AssertKind) -> bool| {
            let is = |inst: &Inst| matches!(inst, Inst::Assert(kind) if test(kind));
            compiler.insts.iter().any(is)
        };
        let known = KnownSets {
            line_asserts: has(|k| matches!(k, AssertKind::StartLine)),
            word_asserts: has(|k| {
                matches!(k, AssertKind::WordBoundary | AssertKind::NotWordBoundary)
            }),
            ..KnownSets::default()
        };
        Ok(Self {
            insts: compiler.insts,
            flags,
            known: RefCell::new(known),
            groups: if captures {
                parser.groups.min(MAX_CAPTURE_GROUPS)
            } else {
                0
            },
        })
    }

    pub(crate) fn groups(&self) -> usize {
        self.groups
    }

    /// The leftmost match that starts at `from` or later, as `[start, end, start1, end1, ..]`
    /// in characters, `usize::MAX` for a group that took no part. `budget` is reduced by the
    /// work done; `Err` when it runs out.
    pub(crate) fn find(
        &self,
        chars: &[char],
        from: usize,
        budget: &mut u64,
    ) -> Result<Option<Vec<usize>>, RegexTimeout> {
        let slots = 2 * (self.groups + 1);
        let mut curr: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut next: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut visited = vec![usize::MAX; self.insts.len()];
        let mut stack = Vec::new();
        let mut found = None;
        for pos in from..=chars.len() {
            if found.is_none() {
                let mut start = vec![usize::MAX; slots];
                start[0] = pos;
                self.follow(0, start, chars, pos, &mut curr, &mut visited, &mut stack);
            }
            if curr.is_empty() && found.is_some() {
                break;
            }
            let ch = chars.get(pos).copied();
            next.clear();
            for (pc, mut saved) in curr.drain(..) {
                *budget = budget.checked_sub(slots as u64).ok_or(RegexTimeout)?;
                let matched = match (&self.insts[pc], ch) {
                    (Inst::Match, _) => {
                        saved[1] = pos;
                        found = Some(saved);
                        // The threads after this one have lower priority.
                        break;
                    }
                    (Inst::Char(c), Some(ch)) => chars_eq(*c, ch, self.flags.case_insensitive),
                    (Inst::AnyChar, Some(ch)) => self.flags.dot_matches_newline || ch != '\n',
                    (Inst::Class(cls), Some(ch)) => cls.matches(ch, self.flags.case_insensitive),
                    _ => false,
                };
                if matched {
                    self.follow(
                        pc + 1,
                        saved,
                        chars,
                        pos + 1,
                        &mut next,
                        &mut visited,
                        &mut stack,
                    );
                }
            }
            std::mem::swap(&mut curr, &mut next);
            *budget = budget.checked_sub(1).ok_or(RegexTimeout)?;
        }
        Ok(found)
    }

    /// Adds to `dst` the threads reachable from `pc` without reading, in priority order.
    #[allow(clippy::too_many_arguments)] // The buffers of one search.
    fn follow(
        &self,
        pc: usize,
        saved: Vec<usize>,
        chars: &[char],
        pos: usize,
        dst: &mut Vec<(usize, Vec<usize>)>,
        visited: &mut [usize],
        stack: &mut Vec<(usize, Vec<usize>)>,
    ) {
        stack.push((pc, saved));
        while let Some((pc, mut saved)) = stack.pop() {
            if visited[pc] == pos {
                continue;
            }
            visited[pc] = pos;
            match self.insts[pc] {
                Inst::Jump(target) => stack.push((target, saved)),
                Inst::Split(a, b) => {
                    stack.push((b, saved.clone()));
                    stack.push((a, saved));
                }
                Inst::Save(slot) => {
                    saved[slot] = pos;
                    stack.push((pc + 1, saved));
                }
                Inst::Assert(kind) => {
                    if eval_assert(kind, chars, pos) {
                        stack.push((pc + 1, saved));
                    }
                }
                Inst::Char(_) | Inst::AnyChar | Inst::Class(_) | Inst::Match => {
                    dst.push((pc, saved));
                }
            }
        }
    }

    /// Evaluates an unanchored match (MySQL `REGEXP` / `REGEXP_LIKE` semantics) in guaranteed
    /// `O(text.chars().count() * self.insts.len())` linear time.
    ///
    /// The instructions reached at a position depend only on those at the position before and the
    /// character between, so each such step is worked out once and then looked up.
    pub fn is_match(&self, text: &str) -> bool {
        let known = &mut *self.known.borrow_mut();
        let mut set = match known.start {
            Some(start) => start,
            None => {
                let start = self.reached(known, vec![0], Before::Start);
                known.start = Some(start);
                start
            }
        };
        let mut rest = text.as_bytes();
        while let [byte, after @ ..] = rest {
            if set <= DEAD {
                return set == MATCHED;
            }
            let next = if byte.is_ascii() {
                let next = known.sets[set as usize].next[usize::from(*byte)];
                rest = after;
                if next == UNKNOWN {
                    self.step(known, set, char::from(*byte))
                } else {
                    next
                }
            } else {
                let at = text.len() - rest.len();
                let ch = text[at..].chars().next().expect("a character starts here");
                rest = &rest[ch.len_utf8()..];
                match known.next_other.get(&(set, ch)) {
                    Some(&next) => next,
                    None => self.step(known, set, ch),
                }
            };
            set = next;
        }
        if set <= DEAD {
            return set == MATCHED;
        }
        let reached = &mut known.sets[set as usize];
        *reached
            .at_end
            .get_or_insert_with(|| self.resolve(&reached.pcs, reached.before, None).is_none())
    }

    /// Works out the set that follows `set` after the character `ch`, and keeps the answer.
    fn step(&self, known: &mut KnownSets, set: u32, ch: char) -> u32 {
        let from = &known.sets[set as usize];
        let next = match self.resolve(&from.pcs, from.before, Some(ch)) {
            None => MATCHED,
            Some(pcs) => {
                let ci = self.flags.case_insensitive;
                let mut seeds: Vec<u32> = pcs
                    .into_iter()
                    .filter(|&pc| match &self.insts[pc as usize] {
                        Inst::Char(expected) => chars_eq(*expected, ch, ci),
                        Inst::AnyChar => self.flags.dot_matches_newline || ch != '\n',
                        Inst::Class(class) => class.matches(ch, ci),
                        _ => false,
                    })
                    .map(|pc| pc + 1)
                    .collect();
                // A match can start at every position.
                seeds.push(0);
                let before = if known.line_asserts && ch == '\n' {
                    Before::Newline
                } else if known.word_asserts && is_word_char(ch) {
                    Before::Word
                } else {
                    Before::Other
                };
                if known.sets.len() + known.next_other.len() / 32 >= MAX_KNOWN_SETS {
                    // Start over, with an answer that nothing refers to.
                    known.forget();
                    return self.reached(known, seeds, before);
                }
                self.reached(known, seeds, before)
            }
        };
        if ch.is_ascii() {
            known.sets[set as usize].next[ch as usize] = next;
        } else {
            known.next_other.insert((set, ch), next);
        }
        next
    }

    /// The set of everything that is reached from `seeds` without reading. Assertions about the
    /// next character stay in it.
    fn reached(&self, known: &mut KnownSets, seeds: Vec<u32>, before: Before) -> u32 {
        let Some(pcs) = self.follow_all(seeds, before, None) else {
            return MATCHED;
        };
        if pcs.is_empty() && !known.line_asserts {
            return DEAD;
        }
        if known.sets.is_empty() {
            // The places of `MATCHED` and `DEAD`.
            known
                .sets
                .extend([KnownSet::default(), KnownSet::default()]);
        }
        let key = (pcs, before);
        if let Some(&set) = known.by_content.get(&key) {
            return set;
        }
        let set = known.sets.len() as u32;
        known.sets.push(KnownSet {
            pcs: key.0.clone(),
            before,
            ..KnownSet::default()
        });
        known.by_content.insert(key, set);
        set
    }

    /// Decides the assertions of a set, now that the next character is known; `None` stands for
    /// the end of the text. Returns `None` if that completes a match.
    fn resolve(&self, pcs: &[u32], before: Before, next: Option<char>) -> Option<Vec<u32>> {
        let asserts = |&pc: &u32| matches!(self.insts[pc as usize], Inst::Assert(_));
        if !pcs.iter().any(asserts) {
            return Some(pcs.to_vec());
        }
        self.follow_all(pcs.to_vec(), before, Some(next))
    }

    /// Follows all branches from `seeds`. Returns the instructions that read a character and the
    /// assertions that need to know the next one, or `None` if there is a match.
    fn follow_all(
        &self,
        seeds: Vec<u32>,
        before: Before,
        next: Option<Option<char>>,
    ) -> Option<Vec<u32>> {
        let mut seen = vec![false; self.insts.len()];
        let mut stack = seeds;
        let mut reached = Vec::new();
        while let Some(pc) = stack.pop() {
            if std::mem::replace(&mut seen[pc as usize], true) {
                continue;
            }
            match self.insts[pc as usize] {
                Inst::Match => return None,
                Inst::Jump(target) => stack.push(target as u32),
                Inst::Split(a, b) => stack.extend([a as u32, b as u32]),
                Inst::Save(_) => stack.push(pc + 1),
                Inst::Assert(kind) => {
                    let holds = match (kind, next) {
                        (AssertKind::StartText, _) => Some(before == Before::Start),
                        (AssertKind::StartLine, _) => {
                            Some(matches!(before, Before::Start | Before::Newline))
                        }
                        (_, None) => None,
                        (AssertKind::EndText, Some(next)) => Some(next.is_none()),
                        (AssertKind::EndLine, Some(next)) => {
                            Some(matches!(next, None | Some('\n')))
                        }
                        (AssertKind::WordBoundary, Some(next)) => {
                            Some((before == Before::Word) != next.is_some_and(is_word_char))
                        }
                        (AssertKind::NotWordBoundary, Some(next)) => {
                            Some((before == Before::Word) == next.is_some_and(is_word_char))
                        }
                    };
                    match holds {
                        Some(true) => stack.push(pc + 1),
                        Some(false) => {}
                        None => reached.push(pc),
                    }
                }
                Inst::Char(_) | Inst::AnyChar | Inst::Class(_) => reached.push(pc),
            }
        }
        reached.sort_unstable();
        Some(reached)
    }
}

/// Answers of [`KnownSets`] that are not sets: the text matches, or nothing after this can.
const MATCHED: u32 = 0;
const DEAD: u32 = 1;
/// A step that has not been taken yet.
const UNKNOWN: u32 = u32::MAX;
/// Sets that one pattern may keep; each takes about half a kilobyte.
const MAX_KNOWN_SETS: usize = 256;

/// What stands before a position, as far as the pattern asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
enum Before {
    Start,
    Newline,
    Word,
    #[default]
    Other,
}

/// The sets of instructions that texts have led to so far.
#[derive(Debug, Clone, Default)]
struct KnownSets {
    line_asserts: bool,
    word_asserts: bool,
    start: Option<u32>,
    sets: Vec<KnownSet>,
    by_content: FastMap<(Vec<u32>, Before), u32>,
    /// Steps for characters that are not ASCII.
    next_other: FastMap<(u32, char), u32>,
}

impl KnownSets {
    fn forget(&mut self) {
        self.start = None;
        self.sets.clear();
        self.by_content.clear();
        self.next_other.clear();
    }
}

#[derive(Debug, Clone)]
struct KnownSet {
    pcs: Vec<u32>,
    before: Before,
    /// The set after each ASCII character.
    next: [u32; 128],
    /// Whether the text matches if it ends here.
    at_end: Option<bool>,
}

impl Default for KnownSet {
    fn default() -> Self {
        Self {
            pcs: Vec::new(),
            before: Before::Other,
            next: [UNKNOWN; 128],
            at_end: None,
        }
    }
}

#[inline]
fn eval_assert(kind: AssertKind, chars: &[char], pos: usize) -> bool {
    let prev = pos.checked_sub(1).map(|i| chars[i]);
    let next = chars.get(pos).copied();
    match kind {
        AssertKind::StartText => pos == 0,
        AssertKind::EndText => pos == chars.len(),
        AssertKind::StartLine => pos == 0 || prev == Some('\n'),
        AssertKind::EndLine => pos == chars.len() || next == Some('\n'),
        AssertKind::WordBoundary => {
            prev.is_some_and(is_word_char) != next.is_some_and(is_word_char)
        }
        AssertKind::NotWordBoundary => {
            prev.is_some_and(is_word_char) == next.is_some_and(is_word_char)
        }
    }
}

struct NfaCompiler {
    insts: Vec<Inst>,
    steps: usize,
    span: Option<Span>,
    captures: bool,
}

impl NfaCompiler {
    #[inline]
    fn tick(&mut self) -> Result<(), SqlError> {
        self.steps += 1;
        if self.steps > MAX_REGEX_COMPILE_STEPS {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression exceeds maximum compilation work limit ({MAX_REGEX_COMPILE_STEPS} steps)"
                ),
                self.span,
            ));
        }
        Ok(())
    }

    fn push(&mut self, inst: Inst) -> Result<usize, SqlError> {
        if self.insts.len() >= MAX_REGEX_STATES {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression exceeds maximum complexity ({MAX_REGEX_STATES} states)"
                ),
                self.span,
            ));
        }
        let idx = self.insts.len();
        self.insts.push(inst);
        Ok(idx)
    }

    fn emit_ast(&mut self, ast: &RegexAst) -> Result<(), SqlError> {
        self.tick()?;
        match ast {
            RegexAst::Empty => Ok(()),
            RegexAst::Literal(c) => {
                self.push(Inst::Char(*c))?;
                Ok(())
            }
            RegexAst::AnyChar => {
                self.push(Inst::AnyChar)?;
                Ok(())
            }
            RegexAst::Class(cls) => {
                self.push(Inst::Class(cls.clone()))?;
                Ok(())
            }
            RegexAst::Assert(kind) => {
                self.push(Inst::Assert(*kind))?;
                Ok(())
            }
            RegexAst::Concat(items) => {
                for item in items {
                    self.emit_ast(item)?;
                }
                Ok(())
            }
            RegexAst::Alt(branches) => {
                let mut end_jumps = Vec::with_capacity(branches.len());
                for (idx, branch) in branches.iter().enumerate() {
                    let is_last = idx + 1 == branches.len();
                    if is_last {
                        self.emit_ast(branch)?;
                    } else {
                        let split_idx = self.push(Inst::Split(0, 0))?;
                        let branch_start = self.insts.len();
                        self.emit_ast(branch)?;
                        let jmp_idx = self.push(Inst::Jump(0))?;
                        let next_branch = self.insts.len();
                        self.insts[split_idx] = Inst::Split(branch_start, next_branch);
                        end_jumps.push(jmp_idx);
                    }
                }
                let end_pc = self.insts.len();
                for jmp_idx in end_jumps {
                    self.insts[jmp_idx] = Inst::Jump(end_pc);
                }
                Ok(())
            }
            RegexAst::Group(n, inner) => {
                let save = self.captures && *n <= MAX_CAPTURE_GROUPS;
                if save {
                    self.push(Inst::Save(2 * n))?;
                }
                self.emit_ast(inner)?;
                if save {
                    self.push(Inst::Save(2 * n + 1))?;
                }
                Ok(())
            }
            RegexAst::Repeat {
                inner,
                min,
                max,
                lazy,
            } => {
                // The first branch of a split is the preferred one.
                let split = |body, after| {
                    if *lazy {
                        Inst::Split(after, body)
                    } else {
                        Inst::Split(body, after)
                    }
                };
                // Emit `min` mandatory copies.
                for _ in 0..*min {
                    self.tick()?;
                    self.emit_ast(inner)?;
                }
                match max {
                    None => {
                        // Followed by `inner*`.
                        let split_idx = self.push(Inst::Split(0, 0))?;
                        let body_start = self.insts.len();
                        self.emit_ast(inner)?;
                        self.push(Inst::Jump(split_idx))?;
                        let after = self.insts.len();
                        self.insts[split_idx] = split(body_start, after);
                    }
                    Some(max_val) => {
                        // Followed by `max_val - min` optional copies (`inner?`).
                        let opt_count = max_val - min;
                        for _ in 0..opt_count {
                            self.tick()?;
                            let split_idx = self.push(Inst::Split(0, 0))?;
                            let body_start = self.insts.len();
                            self.emit_ast(inner)?;
                            let after = self.insts.len();
                            self.insts[split_idx] = split(body_start, after);
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

/// Patterns that a thread keeps compiled.
const RECENT_PATTERNS: usize = 4;

struct Recent {
    pattern: String,
    flags: RegexFlags,
    captures: bool,
    regex: Rc<CompiledRegex>,
}

/// Compiles `pattern`, unless this thread did that a moment ago: a query uses the same pattern for
/// every row.
pub(crate) fn compiled(
    pattern: &str,
    flags: RegexFlags,
    captures: bool,
    span: Option<Span>,
) -> Result<Rc<CompiledRegex>, SqlError> {
    thread_local! {
        static RECENT: RefCell<VecDeque<Recent>> = const { RefCell::new(VecDeque::new()) };
    }
    RECENT.with_borrow_mut(|recent| {
        let is_wanted =
            |r: &Recent| r.flags == flags && r.captures == captures && r.pattern == pattern;
        if let Some(at) = recent.iter().position(is_wanted) {
            return Ok(Rc::clone(&recent[at].regex));
        }
        let regex = Rc::new(CompiledRegex::build(pattern, flags, span, captures)?);
        recent.truncate(RECENT_PATTERNS - 1);
        recent.push_front(Recent {
            pattern: pattern.to_owned(),
            flags,
            captures,
            regex: Rc::clone(&regex),
        });
        Ok(regex)
    })
}

/// Tests whether `text` matches `pattern`.
pub fn regex_is_match(
    text: &str,
    pattern: &str,
    flags: RegexFlags,
    span: Option<Span>,
) -> Result<bool, SqlError> {
    Ok(compiled(pattern, flags, false, span)?.is_match(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn flags(ci: bool, m: bool, n: bool) -> RegexFlags {
        RegexFlags {
            case_insensitive: ci,
            multiline: m,
            dot_matches_newline: n,
        }
    }

    #[test]
    fn core_operators_classes_escapes_and_modes() {
        assert!(regex_is_match("hello world", "world", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("hello world", "^hello", flags(false, false, false), None).unwrap());
        assert!(
            !regex_is_match("hello world", "^world", flags(false, false, false), None).unwrap()
        );
        assert!(regex_is_match("hello world", "world$", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("cat", "^(cat|dog)$", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("dog", "^(cat|dog)$", flags(false, false, false), None).unwrap());
        assert!(!regex_is_match("cow", "^(cat|dog)$", flags(false, false, false), None).unwrap());

        // Quantifiers
        assert!(regex_is_match("aaab", "^a{2,4}b$", flags(false, false, false), None).unwrap());
        assert!(!regex_is_match("ab", "^a{2,4}b$", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("aaaaab", "^a{2,}b$", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("aab", "^a{2}b$", flags(false, false, false), None).unwrap());

        // Character classes, negation, POSIX, escapes
        assert!(
            regex_is_match("abc123", r"^[a-z]+\d+$", flags(false, false, false), None).unwrap()
        );
        assert!(regex_is_match("a_1", r"^\w+$", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("hello\tworld", r"\s+", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("xyz", "[^0-9]+", flags(false, false, false), None).unwrap());
        assert!(
            regex_is_match("ABC123", "^[[:alnum:]]+$", flags(false, false, false), None).unwrap()
        );
        assert!(regex_is_match("foo bar", r"\bbar\b", flags(false, false, false), None).unwrap());
        assert!(!regex_is_match("foobar", r"\bbar\b", flags(false, false, false), None).unwrap());

        // Case sensitivity
        assert!(!regex_is_match("AbC", "abc", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("AbC", "abc", flags(true, false, false), None).unwrap());
        assert!(regex_is_match("XYZ", "[a-z]+", flags(true, false, false), None).unwrap());

        // Multiline `m` and dot-all `n`
        assert!(
            !regex_is_match("foo\nbar\nbaz", "^bar$", flags(false, false, false), None).unwrap()
        );
        assert!(regex_is_match("foo\nbar\nbaz", "^bar$", flags(false, true, false), None).unwrap());
        assert!(!regex_is_match("a\nb", "a.b", flags(false, false, false), None).unwrap());
        assert!(regex_is_match("a\nb", "a.b", flags(false, false, true), None).unwrap());
    }

    /// A small generator, so that a failure can be repeated.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (self.0 >> 33) as usize % n
        }

        fn pick<'t>(&mut self, items: &[&'t str]) -> &'t str {
            items[self.below(items.len())]
        }

        fn pattern(&mut self, depth: usize) -> String {
            let mut out = String::new();
            for _ in 0..=self.below(4) {
                let atom = match self.below(if depth > 0 { 10 } else { 7 }) {
                    0..=3 => self.pick(&["a", "b", "B", "é", " ", "."]).to_owned(),
                    4 => self
                        .pick(&["[ab]", "[^a]", "[[:alpha:]]", r"\w", r"\s", "[é-ü]"])
                        .to_owned(),
                    5 | 6 => self.pick(&["^", "$", r"\b", r"\B"]).to_owned(),
                    7 | 8 => format!("({})", self.pattern(depth - 1)),
                    _ => format!("({}|{})", self.pattern(depth - 1), self.pattern(depth - 1)),
                };
                let is_assert = ["^", "$", r"\b", r"\B"].contains(&atom.as_str());
                out.push_str(&atom);
                if !is_assert {
                    out.push_str(self.pick(&["", "", "", "*", "+", "?", "{1,2}"]));
                }
            }
            out
        }
    }

    #[test]
    fn is_match_agrees_with_find() {
        let mut random = Random(20_261_224);
        let mut matches = 0;
        for _ in 0..3000 {
            let pattern = random.pattern(2);
            let flags = flags(
                random.below(2) == 0,
                random.below(2) == 0,
                random.below(2) == 0,
            );
            let regex = CompiledRegex::compile(&pattern, flags, None).unwrap();
            for _ in 0..12 {
                let text: String = (0..random.below(9))
                    .map(|_| random.pick(&["a", "b", "A", "B", "é", " ", "\n", "_", "a"]))
                    .collect();
                let chars: Vec<char> = text.chars().collect();
                let found = regex.find(&chars, 0, &mut u64::MAX.clone()).unwrap();
                assert_eq!(
                    regex.is_match(&text),
                    found.is_some(),
                    "{pattern:?} {flags:?} {text:?}"
                );
                matches += u32::from(found.is_some());
            }
        }
        assert!((5_000..31_000).contains(&matches), "{matches} matches");
    }

    #[test]
    fn a_pattern_with_many_states_forgets_and_goes_on() {
        // Remembering which of the last 14 characters were an `a` takes 2^14 sets.
        let regex = CompiledRegex::compile("a.{13}$", flags(false, false, false), None).unwrap();
        let mut random = Random(7);
        for _ in 0..40 {
            let text: String = (0..500).map(|_| random.pick(&["a", "b", "é"])).collect();
            let chars: Vec<char> = text.chars().collect();
            assert_eq!(regex.is_match(&text), chars[500 - 14] == 'a', "{text}");
            assert!(regex.known.borrow().sets.len() <= MAX_KNOWN_SETS + 2);
        }
    }

    #[test]
    fn redos_evil_patterns_finish_in_linear_time() {
        let evil_text = format!("{}c", "a".repeat(2000));
        let start = Instant::now();
        let matched =
            regex_is_match(&evil_text, "^(a+)+b$", flags(false, false, false), None).unwrap();
        let elapsed = start.elapsed();
        assert!(!matched);
        assert!(
            elapsed.as_millis() < 200,
            "ReDoS pattern took too long: {elapsed:?}"
        );

        let evil2 = "a".repeat(500);
        let start2 = Instant::now();
        let matched2 =
            regex_is_match(&evil2, "^(a|aa)+b$", flags(false, false, false), None).unwrap();
        let elapsed2 = start2.elapsed();
        assert!(!matched2);
        assert!(
            elapsed2.as_millis() < 200,
            "ReDoS alternation pattern took too long: {elapsed2:?}"
        );
    }

    #[test]
    fn invalid_patterns_return_mysql_3685() {
        for bad in ["", "[unclosed", "a{5,2}", "*abc", "a**", r"abc\", "[z-a]"] {
            let err = regex_is_match("abc", bad, flags(false, false, false), None).unwrap_err();
            assert_eq!(
                err.errno, 3685,
                "expected 3685 for pattern {bad:?}, got {err}"
            );
            assert_eq!(err.sqlstate, "HY000");
        }
        let err = RegexFlags::from_collation_and_match_type(false, Some("z"), None).unwrap_err();
        assert_eq!(err.errno, 3685);
        // MySQL 8.4.9 reports an unbalanced parenthesis as 3691.
        for bad in ["(unclosed", "a)", "(?:a"] {
            let err = regex_is_match("abc", bad, flags(false, false, false), None).unwrap_err();
            assert_eq!(err.errno, 3691, "{bad:?}: {err}");
        }
    }

    #[test]
    fn nested_zero_state_repetitions_hit_compile_work_limit_fast() {
        for evil_pat in [
            "(((a{0,0}){100}){100}){100}",
            "((){1000}){1000}",
            "((a{0,0}){200}){200}",
        ] {
            let start = Instant::now();
            let err =
                regex_is_match("abc", evil_pat, flags(false, false, false), None).unwrap_err();
            let elapsed = start.elapsed();
            assert_eq!(
                err.errno, 3685,
                "expected 3685 for nested repetition DoS {evil_pat:?}, got {err}"
            );
            assert_eq!(err.sqlstate, "HY000");
            assert!(
                elapsed.as_millis() < 200,
                "compile work limit took too long ({elapsed:?}) for {evil_pat:?}"
            );
        }
    }
}
