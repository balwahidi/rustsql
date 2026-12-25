//! Matches patterns that look around, refer back or do not give back, by trying one way after the
//! other as ICU does. That can take long, so it gives up after a number of steps, as MySQL does.

use super::parse::Assert;
use super::program::Inst;
use super::{CompiledRegex, RegexFailure, holds, set};

/// Entries that the stack may have; MySQL allows 8 MB (`regexp_stack_limit`).
const MAX_STACK: usize = 1 << 19;

/// What to do when the current way does not lead to a match.
enum Undo {
    /// Goes on at an instruction and a position.
    Go(usize, usize),
    /// Gives a slot its value back.
    Set(usize, usize),
}

pub(super) struct Backtracker<'t> {
    regex: &'t CompiledRegex,
    insts: &'t [Inst],
    chars: &'t [char],
    slots: Vec<usize>,
    stack: Vec<Undo>,
    /// Where the match before this one ended.
    last_end: usize,
}

impl<'t> Backtracker<'t> {
    pub(super) fn new(regex: &'t CompiledRegex, chars: &'t [char], last_end: usize) -> Self {
        Self {
            regex,
            insts: &regex.insts,
            chars,
            slots: vec![usize::MAX; regex.slots],
            stack: Vec::new(),
            last_end,
        }
    }

    /// The leftmost match that starts at `from` or later.
    pub(super) fn find(
        mut self,
        from: usize,
        budget: &mut u64,
    ) -> Result<Option<Vec<usize>>, RegexFailure> {
        for start in from..=self.chars.len() {
            if !self.regex.can_start_at(self.chars, start) {
                continue;
            }
            if let Some(end) = self.run(0, start, None, budget)? {
                self.slots[0] = start;
                self.slots[1] = end;
                return Ok(Some(self.slots));
            }
            self.stack.clear();
        }
        Ok(None)
    }

    fn set(&mut self, slot: usize, value: usize) -> Result<(), RegexFailure> {
        let old = std::mem::replace(&mut self.slots[slot], value);
        self.push(Undo::Set(slot, old))
    }

    fn push(&mut self, undo: Undo) -> Result<(), RegexFailure> {
        if self.stack.len() >= MAX_STACK {
            return Err(RegexFailure::Stack);
        }
        self.stack.push(undo);
        Ok(())
    }

    /// Follows the instructions from `pc` and returns where the match ends, which has to be `end` if
    /// that is given.
    fn run(
        &mut self,
        mut pc: usize,
        mut pos: usize,
        end: Option<usize>,
        budget: &mut u64,
    ) -> Result<Option<usize>, RegexFailure> {
        let base = self.stack.len();
        loop {
            *budget = budget.checked_sub(1).ok_or(RegexFailure::Timeout)?;
            let ch = self.chars.get(pos).copied();
            let reads = |matches: bool| matches.then_some(1);
            // How many characters the instruction reads, if it matches.
            let read = match &self.insts[pc] {
                Inst::Char(c) => reads(ch == Some(*c)),
                Inst::Folded(c) => reads(ch.is_some_and(|ch| set::fold(ch) == *c)),
                Inst::AnyButLineEnd { unix } => {
                    reads(ch.is_some_and(|ch| !super::ends_line(ch, *unix)))
                }
                Inst::Any => reads(ch.is_some()),
                Inst::RestOfLineEnd => {
                    let is_rest = ch == Some('\n') && pos > 0 && self.chars[pos - 1] == '\r';
                    Some(usize::from(is_rest))
                }
                Inst::Set(set) => reads(ch.is_some_and(|ch| set.matches(ch))),
                Inst::Assert(Assert::EndOfLast) => (pos == self.last_end).then_some(0),
                Inst::Assert(kind) => holds(*kind, self.chars, pos).then_some(0),
                Inst::Jump(to) => {
                    pc = *to;
                    continue;
                }
                Inst::Split(first, second) => {
                    let (first, second) = (*first, *second);
                    self.push(Undo::Go(second, pos))?;
                    pc = first;
                    continue;
                }
                Inst::Save(slot) => {
                    let slot = *slot;
                    self.set(slot, pos)?;
                    Some(0)
                }
                Inst::Loop { slot, back, out } => {
                    pc = if self.slots[*slot] == pos {
                        *out
                    } else {
                        *back
                    };
                    continue;
                }
                Inst::Look {
                    behind,
                    negative,
                    end,
                } => {
                    let (behind, negative, end) = (*behind, *negative, *end);
                    let before = self.stack.len();
                    let found = match behind {
                        None => self.run(pc + 1, pos, None, budget)?.is_some(),
                        Some((least, most)) => {
                            let mut found = false;
                            for start in (pos.saturating_sub(most)..=pos).rev().skip(least) {
                                if self.run(pc + 1, start, Some(pos), budget)?.is_some() {
                                    found = true;
                                    break;
                                }
                            }
                            found
                        }
                    };
                    if found != negative {
                        pc = end;
                        continue;
                    }
                    self.undo(before);
                    None
                }
                Inst::Atomic { end } => {
                    let end = *end;
                    if let Some(after) = self.run(pc + 1, pos, None, budget)? {
                        (pc, pos) = (end, after);
                        continue;
                    }
                    None
                }
                Inst::BackReference {
                    group,
                    ignores_case,
                } => {
                    let (first, last) = (self.slots[2 * group], self.slots[2 * group + 1]);
                    if first == usize::MAX || last == usize::MAX {
                        None
                    } else {
                        same(&self.chars[first..last], &self.chars[pos..], *ignores_case)
                    }
                }
                Inst::Match => {
                    if end.is_none_or(|end| end == pos) {
                        // The ways that were left are given up, but not what was recorded.
                        let mut kept = base;
                        for i in base..self.stack.len() {
                            if matches!(self.stack[i], Undo::Set(..)) {
                                self.stack.swap(kept, i);
                                kept += 1;
                            }
                        }
                        self.stack.truncate(kept);
                        return Ok(Some(pos));
                    }
                    None
                }
            };
            if let Some(read) = read {
                pc += 1;
                pos += read;
                continue;
            }
            match self.undo(base) {
                Some(next) => (pc, pos) = next,
                None => return Ok(None),
            }
        }
    }

    /// Goes back to the last way that is left, or to when the stack had `base` entries.
    fn undo(&mut self, base: usize) -> Option<(usize, usize)> {
        while self.stack.len() > base {
            match self.stack.pop()? {
                Undo::Go(pc, pos) => return Some((pc, pos)),
                Undo::Set(slot, old) => self.slots[slot] = old,
            }
        }
        None
    }
}

/// How many characters at the start of `text` are `group`.
fn same(group: &[char], text: &[char], ignores_case: bool) -> Option<usize> {
    if !ignores_case {
        return text.starts_with(group).then_some(group.len());
    }
    let mut wanted = Vec::with_capacity(group.len());
    for &ch in group {
        set::fold_all(ch, &mut wanted);
    }
    let mut found = Vec::new();
    let mut read = 0;
    while found.len() < wanted.len() {
        set::fold_all(*text.get(read)?, &mut found);
        read += 1;
        if !wanted.starts_with(&found) {
            return None;
        }
    }
    Some(read)
}
