//! Regular expressions for `REGEXP`, `RLIKE` and the `REGEXP_*` functions, with the syntax of ICU, which
//! MySQL uses.
//!
//! A pattern becomes a Thompson automaton: matching takes at most `O(text * states)`, with a bounded
//! length, nesting depth, repetition count and number of states, so no pattern can make it take
//! exponential time. Only a pattern that looks around, refers back to a group or does not give back is
//! matched by trying one way after the other ([`backtrack`]), within a number of steps.

mod backtrack;
mod parse;
mod program;
mod set;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use self::backtrack::Backtracker;
use self::parse::{Assert, Parser};
use self::program::{Compiler, Inst};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::fast_hash::FastMap;

/// Maximum allowed regex pattern length in bytes.
pub const MAX_REGEX_PATTERN_BYTES: usize = 8_192;
/// Maximum allowed parenthesized group nesting depth.
pub const MAX_REGEX_NESTING_DEPTH: usize = 99;
/// Maximum repetition bound in `{m}`, `{m,}`, `{m,n}`.
pub const MAX_REGEX_QUANTIFIER: usize = MAX_REGEX_STATES;
/// Maximum number of compiled NFA instructions.
pub const MAX_REGEX_STATES: usize = 4_096;
/// Maximum compilation AST-expansion work steps (blocks zero-state nested repetition DoS).
pub const MAX_REGEX_COMPILE_STEPS: usize = 16_384;

/// Most groups whose positions are recorded.
const MAX_CAPTURE_GROUPS: usize = 256;

/// Steps that one row may take in [`CompiledRegex::is_match`], about ten times as many as in MySQL
/// (`regexp_time_limit`).
const MATCH_BUDGET: u64 = 10_000_000;

/// Why a search was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegexFailure {
    /// It did more work than it is allowed.
    Timeout,
    /// It had to remember too many ways to go back to.
    Stack,
}

impl RegexFailure {
    pub(crate) fn error(self, span: Option<Span>) -> SqlError {
        let (errno, message) = match self {
            Self::Timeout => (3699, "Timeout exceeded in regular expression match."),
            Self::Stack => (3698, "Overflow in the regular expression backtrack stack."),
        };
        SqlError::new(ErrorCategory::LimitExceeded, errno, "HY000", message, span)
    }
}

/// Match mode flags parsed from MySQL `REGEXP_LIKE` `match_type` (or connection collation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexFlags {
    pub case_insensitive: bool,
    pub multiline: bool,
    pub dot_matches_newline: bool,
    /// Only `\n` ends a line.
    pub unix_lines: bool,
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
            unix_lines: false,
        };
        if let Some(mt) = match_type {
            for ch in mt.chars() {
                match ch {
                    'c' => flags.case_insensitive = false,
                    'i' => flags.case_insensitive = true,
                    'm' => flags.multiline = true,
                    'n' => flags.dot_matches_newline = true,
                    'u' => flags.unix_lines = true,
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

/// A pattern that is ready to match.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    insts: Vec<Inst>,
    /// What [`Self::is_match`] has learned so far.
    known: RefCell<KnownSets>,
    /// Capturing groups, counted only if their positions are wanted.
    groups: usize,
    /// How many positions the instructions record.
    slots: usize,
    needs_backtracking: bool,
    /// Whether `$` can match before the last line end.
    has_end: bool,
    /// Whether every match starts at the start of a line, which is not between the two characters of
    /// one line end.
    starts_lines: bool,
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
        let mut parser = Parser::new(pattern, flags, span)?;
        let ast = parser.parse()?;
        let captures = captures || parser.has_back_references;
        let mut compiler = Compiler::new(captures, parser.groups, span);
        if compiler.has_too_many_groups() {
            return Err(SqlError::invalid_regex(
                format!("Regular expression has more than {MAX_CAPTURE_GROUPS} capture groups"),
                span,
            ));
        }
        compiler.emit(&ast)?;
        compiler.push(Inst::Match)?;
        let has = |test: fn(&Inst) -> bool| compiler.insts.iter().any(test);
        let known = KnownSets {
            line_asserts: has(|inst| {
                matches!(
                    inst,
                    Inst::RestOfLineEnd
                        | Inst::Assert(Assert::StartLine { .. } | Assert::EndLine { .. })
                )
            }),
            word_asserts: has(|inst| {
                matches!(
                    inst,
                    Inst::Assert(Assert::WordBoundary | Assert::NotWordBoundary)
                )
            }),
            ..KnownSets::default()
        };
        Ok(Self {
            known: RefCell::new(known),
            groups: if captures { parser.groups } else { 0 },
            slots: compiler.slots,
            needs_backtracking: compiler.needs_backtracking,
            has_end: has(|inst| matches!(inst, Inst::Assert(Assert::EndText { .. }))),
            starts_lines: compiler
                .insts
                .iter()
                .find(|inst| !matches!(inst, Inst::Save(_)))
                .is_some_and(|inst| {
                    matches!(inst, Inst::Assert(Assert::StartLine { unix: false }))
                }),
            insts: compiler.insts,
        })
    }

    pub(crate) fn groups(&self) -> usize {
        self.groups
    }

    fn can_start_at(&self, chars: &[char], pos: usize) -> bool {
        !self.starts_lines || pos == 0 || !matches!(chars[pos - 1..], ['\r', '\n', ..])
    }

    /// The leftmost match that starts at `from` or later, as `[start, end, start1, end1, ..]`
    /// in characters, `usize::MAX` for a group that took no part. The match before it ended at
    /// `last_end`. `budget` is reduced by the work done; `Err` when it runs out.
    pub(crate) fn find(
        &self,
        chars: &[char],
        from: usize,
        last_end: usize,
        budget: &mut u64,
    ) -> Result<Option<Vec<usize>>, RegexFailure> {
        if self.needs_backtracking {
            return Backtracker::new(self, chars, last_end).find(from, budget);
        }
        let slots = self.slots;
        let mut curr: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut next: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut visited = vec![usize::MAX; self.insts.len()];
        let mut stack = Vec::new();
        let mut found = None;
        for pos in from..=chars.len() {
            if found.is_none() && self.can_start_at(chars, pos) {
                let mut start = vec![usize::MAX; slots];
                start[0] = pos;
                let at = (pos, last_end);
                self.follow(0, start, chars, at, &mut curr, &mut visited, &mut stack);
            }
            if curr.is_empty() && found.is_some() {
                break;
            }
            let ch = chars.get(pos).copied();
            next.clear();
            for (pc, mut saved) in curr.drain(..) {
                *budget = budget
                    .checked_sub(slots as u64)
                    .ok_or(RegexFailure::Timeout)?;
                let matched = match (&self.insts[pc], ch) {
                    (Inst::Match, _) => {
                        saved[1] = pos;
                        found = Some(saved);
                        // The threads after this one have lower priority.
                        break;
                    }
                    (inst, Some(ch)) => reads(inst, ch),
                    _ => false,
                };
                if matched {
                    self.follow(
                        pc + 1,
                        saved,
                        chars,
                        (pos + 1, last_end),
                        &mut next,
                        &mut visited,
                        &mut stack,
                    );
                }
            }
            std::mem::swap(&mut curr, &mut next);
            *budget = budget.checked_sub(1).ok_or(RegexFailure::Timeout)?;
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
        (pos, last_end): (usize, usize),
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
                Inst::Loop { slot, back, out } => {
                    stack.push((if saved[slot] == pos { out } else { back }, saved));
                }
                Inst::Split(a, b) => {
                    stack.push((b, saved.clone()));
                    stack.push((a, saved));
                }
                Inst::Save(slot) => {
                    saved[slot] = pos;
                    stack.push((pc + 1, saved));
                }
                Inst::Assert(kind) => {
                    let holds = match kind {
                        Assert::EndOfLast => pos == last_end,
                        _ => holds(kind, chars, pos),
                    };
                    if holds {
                        stack.push((pc + 1, saved));
                    }
                }
                Inst::RestOfLineEnd
                    if chars.get(pos) != Some(&'\n') || pos == 0 || chars[pos - 1] != '\r' =>
                {
                    stack.push((pc + 1, saved));
                }
                _ => dst.push((pc, saved)),
            }
        }
    }

    /// Whether the pattern matches somewhere in `text`.
    ///
    /// The instructions reached at a position depend only on those at the position before and the
    /// character between, so each such step is worked out once and then looked up.
    pub(crate) fn is_match(&self, text: &str) -> Result<bool, RegexFailure> {
        if self.needs_backtracking || self.has_end && text.ends_with(set::is_line_end) {
            let chars: Vec<char> = text.chars().collect();
            let mut budget = if self.needs_backtracking {
                MATCH_BUDGET
            } else {
                u64::MAX
            };
            return Ok(self.find(&chars, 0, 0, &mut budget)?.is_some());
        }
        Ok(self.is_match_by_sets(text))
    }

    fn is_match_by_sets(&self, text: &str) -> bool {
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
                let mut seeds: Vec<u32> = pcs
                    .into_iter()
                    .filter(|&pc| reads(&self.insts[pc as usize], ch))
                    .map(|pc| pc + 1)
                    .collect();
                // A match can start at every position.
                seeds.push(0);
                let before = match from.before {
                    _ if known.line_asserts && ch == '\r' => Before::Return,
                    _ if known.line_asserts && ch == '\n' => Before::Newline,
                    _ if known.line_asserts && set::is_line_end(ch) => Before::LineEnd,
                    // An accent belongs to the letter before it.
                    before if known.word_asserts && set::is_mark(ch) => {
                        if before == Before::Word {
                            Before::Word
                        } else {
                            Before::Other
                        }
                    }
                    _ if known.word_asserts && set::is_word(ch) => Before::Word,
                    _ => Before::Other,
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
        let asserts = |&pc: &u32| {
            matches!(
                self.insts[pc as usize],
                Inst::Assert(_) | Inst::RestOfLineEnd
            )
        };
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
                Inst::Loop { back, out, .. } => stack.extend([back as u32, out as u32]),
                Inst::Assert(kind) => match holds_between(kind, before, next) {
                    Some(true) => stack.push(pc + 1),
                    Some(false) => {}
                    None => reached.push(pc),
                },
                Inst::RestOfLineEnd => match next {
                    _ if before != Before::Return => stack.push(pc + 1),
                    Some(next) if next != Some('\n') => stack.push(pc + 1),
                    _ => reached.push(pc),
                },
                _ => reached.push(pc),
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
    /// A `\r`.
    Return,
    /// A `\n`.
    Newline,
    /// Any other character that ends a line.
    LineEnd,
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

/// Whether an instruction that reads a character reads this one.
fn reads(inst: &Inst, ch: char) -> bool {
    match inst {
        Inst::Char(c) => *c == ch,
        Inst::Folded(c) => *c == set::fold(ch),
        Inst::AnyButLineEnd { unix } => !ends_line(ch, *unix),
        Inst::Any => true,
        // It is only asked if the character before was a `\r`.
        Inst::RestOfLineEnd => ch == '\n',
        Inst::Set(set) => set.matches(ch),
        _ => false,
    }
}

fn ends_line(ch: char, unix: bool) -> bool {
    if unix {
        ch == '\n'
    } else {
        set::is_line_end(ch)
    }
}

/// Whether the text has a boundary between two characters, of which the first is no accent.
fn is_boundary(after_word: bool, next: Option<char>) -> bool {
    match next {
        Some(next) if set::is_mark(next) => false,
        next => after_word != next.is_some_and(set::is_word),
    }
}

/// Whether an assertion holds at `pos`. [`Assert::EndOfLast`] is for the caller.
fn holds(kind: Assert, chars: &[char], pos: usize) -> bool {
    let last = pos.checked_sub(1).map(|i| chars[i]);
    let rest = &chars[pos..];
    let after_word = || {
        let letter = chars[..pos].iter().rev().find(|c| !set::is_mark(**c));
        letter.is_some_and(|&c| set::is_word(c))
    };
    match kind {
        Assert::StartText => pos == 0,
        Assert::StartLine { unix } => match last {
            None => true,
            Some(last) => ends_line(last, unix) && (unix || !rest.is_empty()),
        },
        Assert::EndText { unix } => match rest {
            [] => true,
            [last_char] => {
                ends_line(*last_char, unix) && (unix || *last_char != '\n' || last != Some('\r'))
            }
            ['\r', '\n'] => !unix,
            _ => false,
        },
        Assert::EndLine { unix } => match rest.first() {
            None => true,
            Some(&next) => ends_line(next, unix) && (unix || next != '\n' || last != Some('\r')),
        },
        Assert::End => rest.is_empty(),
        Assert::WordBoundary => is_boundary(after_word(), rest.first().copied()),
        Assert::NotWordBoundary => !is_boundary(after_word(), rest.first().copied()),
        Assert::EndOfLast => false,
    }
}

/// The same from what stands before and the next character; `None` if it depends on the latter,
/// which is not known yet. The text does not end in a line end if there is an [`Assert::EndText`].
fn holds_between(kind: Assert, before: Before, next: Option<Option<char>>) -> Option<bool> {
    match kind {
        Assert::StartText | Assert::EndOfLast => Some(before == Before::Start),
        Assert::StartLine { unix } => match before {
            Before::Start => Some(true),
            Before::Newline if unix => Some(true),
            Before::Return | Before::Newline | Before::LineEnd if !unix => {
                next.map(|next| next.is_some())
            }
            _ => Some(false),
        },
        Assert::EndText { .. } | Assert::End => next.map(|next| next.is_none()),
        Assert::EndLine { unix } => next.map(|next| match next {
            None => true,
            Some(next) => {
                ends_line(next, unix) && (unix || next != '\n' || before != Before::Return)
            }
        }),
        Assert::WordBoundary => next.map(|next| is_boundary(before == Before::Word, next)),
        Assert::NotWordBoundary => next.map(|next| !is_boundary(before == Before::Word, next)),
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
    compiled(pattern, flags, false, span)?
        .is_match(text)
        .map_err(|failure| failure.error(span))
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
            unix_lines: false,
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
                let found = regex.find(&chars, 0, 0, &mut u64::MAX.clone()).unwrap();
                assert_eq!(
                    regex.is_match(&text).unwrap(),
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
            assert_eq!(
                regex.is_match(&text).unwrap(),
                chars[500 - 14] == 'a',
                "{text}"
            );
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
    fn invalid_patterns_return_the_error_of_mysql() {
        for (bad, errno) in [
            ("", 3685),
            ("[unclosed", 3696),
            ("a{5,2}", 3693),
            ("*abc", 3688),
            ("a**", 3688),
            (r"abc\", 3689),
            ("[z-a]", 3697),
        ] {
            let err = regex_is_match("abc", bad, flags(false, false, false), None).unwrap_err();
            assert_eq!(err.errno, errno, "{bad:?}: {err}");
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
