//! The instructions that a pattern becomes.

use super::parse::{Assert, Ast, Greed};
use super::set::{self, Set};
use super::{MAX_CAPTURE_GROUPS, MAX_REGEX_COMPILE_STEPS, MAX_REGEX_STATES};
use crate::error::{Span, SqlError};

#[derive(Debug, Clone)]
pub(super) enum Inst {
    Char(char),
    /// A character that differs at most in case from this one, which is [`set::fold`]ed.
    Folded(char),
    /// Any character that does not end a line.
    AnyButLineEnd {
        unix: bool,
    },
    Any,
    /// Reads the `\n` of a `\r\n` whose `\r` was the character before, and nothing otherwise.
    RestOfLineEnd,
    Set(Box<Set>),
    Assert(Assert),
    Jump(usize),
    Split(usize, usize),
    /// Records the position in a slot.
    Save(usize),
    /// Goes to `back` if the position is another one than the one that the slot has, else to `out`: a
    /// loop ends when it no longer reads anything.
    Loop {
        slot: usize,
        back: usize,
        out: usize,
    },
    /// What follows is about the text before (from the fewest to the most characters) or after the
    /// position. It goes on at `end`.
    Look {
        behind: Option<(usize, usize)>,
        negative: bool,
        end: usize,
    },
    /// What follows never gives back what it matched. It goes on at `end`.
    Atomic {
        end: usize,
    },
    BackReference {
        group: usize,
        ignores_case: bool,
    },
    /// The end of the pattern, or of what follows a `Look` or `Atomic`.
    Match,
}

pub(super) struct Compiler {
    pub(super) insts: Vec<Inst>,
    steps: usize,
    span: Option<Span>,
    captures: bool,
    /// How many positions a match records.
    pub(super) slots: usize,
    /// There is something that only [`super::backtrack`] can do.
    pub(super) needs_backtracking: bool,
}

type Result<T> = std::result::Result<T, SqlError>;

impl Compiler {
    pub(super) fn new(captures: bool, groups: usize, span: Option<Span>) -> Self {
        Self {
            insts: Vec::with_capacity(32),
            steps: 0,
            span,
            captures,
            slots: if captures { 2 * (groups + 1) } else { 2 },
            needs_backtracking: false,
        }
    }

    fn tick(&mut self) -> Result<()> {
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

    pub(super) fn push(&mut self, inst: Inst) -> Result<usize> {
        if self.insts.len() >= MAX_REGEX_STATES {
            return Err(SqlError::invalid_regex(
                format!(
                    "Regular expression exceeds maximum complexity ({MAX_REGEX_STATES} states)"
                ),
                self.span,
            ));
        }
        self.insts.push(inst);
        Ok(self.insts.len() - 1)
    }

    pub(super) fn emit(&mut self, ast: &Ast) -> Result<()> {
        self.tick()?;
        match ast {
            Ast::Empty => {}
            Ast::Char(ch, false) => {
                self.push(Inst::Char(*ch))?;
            }
            Ast::Char(ch, true) => self.emit_folded(&[*ch])?,
            Ast::AnyChar {
                line_ends: false,
                unix,
            } => {
                self.push(Inst::AnyButLineEnd { unix: *unix })?;
            }
            Ast::AnyChar { unix, .. } => {
                self.push(Inst::Any)?;
                if !unix {
                    self.push(Inst::RestOfLineEnd)?;
                }
            }
            Ast::LineEnd => {
                if let Some(class) = set::Class::of_escape('v') {
                    self.push(Inst::Set(Box::new(Set::of(class, false))))?;
                }
                self.push(Inst::RestOfLineEnd)?;
            }
            Ast::Set(set) => {
                self.push(Inst::Set(set.clone()))?;
            }
            Ast::Assert(kind) => {
                self.push(Inst::Assert(*kind))?;
            }
            Ast::Concat(items) => {
                let mut rest = &items[..];
                while let Some(first) = rest.first() {
                    let text: Vec<char> = rest
                        .iter()
                        .map_while(|item| match item {
                            Ast::Char(ch, true) => Some(*ch),
                            _ => None,
                        })
                        .collect();
                    if text.is_empty() {
                        self.emit(first)?;
                        rest = &rest[1..];
                    } else {
                        self.emit_folded(&text)?;
                        rest = &rest[text.len()..];
                    }
                }
            }
            Ast::Alt(branches) => self.emit_alternatives(branches)?,
            Ast::Group(number, inner) => {
                if self.captures {
                    self.push(Inst::Save(2 * number))?;
                }
                self.emit(inner)?;
                if self.captures {
                    self.push(Inst::Save(2 * number + 1))?;
                }
            }
            Ast::Atomic(inner) => self.emit_atomic(inner)?,
            Ast::Look {
                behind,
                negative,
                inner,
            } => {
                let (least, most) = inner.length();
                let behind = behind.then_some((least, most.unwrap_or(usize::MAX)));
                self.needs_backtracking = true;
                let at = self.push(Inst::Match)?;
                self.emit(inner)?;
                self.push(Inst::Match)?;
                self.insts[at] = Inst::Look {
                    behind,
                    negative: *negative,
                    end: self.insts.len(),
                };
            }
            Ast::BackReference(group, ignores_case) => {
                self.needs_backtracking = true;
                self.push(Inst::BackReference {
                    group: *group,
                    ignores_case: *ignores_case,
                })?;
            }
            Ast::Repeat {
                inner,
                min,
                max,
                greed: Greed::Possessive,
            } => self.emit_atomic(&Ast::Repeat {
                inner: inner.clone(),
                min: *min,
                max: *max,
                greed: Greed::Greedy,
            })?,
            Ast::Repeat {
                inner,
                min,
                max,
                greed,
            } => self.emit_repeat(inner, *min, *max, *greed == Greed::Lazy)?,
        }
        Ok(())
    }

    fn emit_atomic(&mut self, inner: &Ast) -> Result<()> {
        self.needs_backtracking = true;
        let at = self.push(Inst::Match)?;
        self.emit(inner)?;
        self.push(Inst::Match)?;
        self.insts[at] = Inst::Atomic {
            end: self.insts.len(),
        };
        Ok(())
    }

    /// Characters of any case. Some characters are the same as two or three others: `ß` as `ss`.
    fn emit_folded(&mut self, text: &[char]) -> Result<()> {
        let mut folded = Vec::with_capacity(text.len());
        for &ch in text {
            set::fold_all(ch, &mut folded);
        }
        // Jumps to the place of a character, or to the end.
        let mut jumps: Vec<(usize, usize)> = Vec::new();
        let mut places = Vec::with_capacity(folded.len() + 1);
        for (at, &ch) in folded.iter().enumerate() {
            places.push(self.insts.len());
            if folded.len() > 1 {
                for (short, long) in set::expansions() {
                    if long[0] == ch && folded[at..].starts_with(long) {
                        let split = self.push(Inst::Match)?;
                        self.push(Inst::Char(*short))?;
                        jumps.push((self.push(Inst::Match)?, at + long.len()));
                        self.insts[split] = Inst::Split(self.insts.len(), split + 1);
                    }
                }
            }
            let has_case = !ch.is_ascii() || ch.is_ascii_alphabetic();
            self.push(if has_case {
                Inst::Folded(ch)
            } else {
                Inst::Char(ch)
            })?;
        }
        places.push(self.insts.len());
        for (jump, to) in jumps {
            self.insts[jump] = Inst::Jump(places[to]);
        }
        Ok(())
    }

    fn emit_alternatives(&mut self, branches: &[Ast]) -> Result<()> {
        let mut jumps = Vec::with_capacity(branches.len());
        for (i, branch) in branches.iter().enumerate() {
            if i + 1 == branches.len() {
                self.emit(branch)?;
                break;
            }
            let split = self.push(Inst::Match)?;
            self.emit(branch)?;
            jumps.push(self.push(Inst::Match)?);
            self.insts[split] = Inst::Split(split + 1, self.insts.len());
        }
        let end = self.insts.len();
        for jump in jumps {
            self.insts[jump] = Inst::Jump(end);
        }
        Ok(())
    }

    fn emit_repeat(
        &mut self,
        inner: &Ast,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    ) -> Result<()> {
        // The first branch of a split is the preferred one.
        let split = |body, after| {
            if lazy {
                Inst::Split(after, body)
            } else {
                Inst::Split(body, after)
            }
        };
        for _ in 0..min {
            self.tick()?;
            self.emit(inner)?;
        }
        let Some(max) = max else {
            let start = self.push(Inst::Match)?;
            if inner.may_be_empty() {
                let slot = self.slots;
                self.slots += 1;
                self.push(Inst::Save(slot))?;
                self.emit(inner)?;
                let end = self.push(Inst::Match)?;
                self.insts[end] = Inst::Loop {
                    slot,
                    back: start,
                    out: end + 1,
                };
            } else {
                self.emit(inner)?;
                self.push(Inst::Jump(start))?;
            }
            self.insts[start] = split(start + 1, self.insts.len());
            return Ok(());
        };
        let mut splits = Vec::new();
        for _ in min..max {
            self.tick()?;
            splits.push(self.push(Inst::Match)?);
            self.emit(inner)?;
        }
        let end = self.insts.len();
        for at in splits {
            self.insts[at] = split(at + 1, end);
        }
        Ok(())
    }

    /// Whether there are more groups than their positions can be recorded for.
    pub(super) fn has_too_many_groups(&self) -> bool {
        self.captures && self.slots > 2 * (MAX_CAPTURE_GROUPS + 1)
    }
}
