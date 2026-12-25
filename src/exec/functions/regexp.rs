//! `REGEXP_INSTR`, `REGEXP_SUBSTR` and `REGEXP_REPLACE`.

use std::rc::Rc;

use super::string::{Str, string_value, text_result};
use super::*;
use crate::regex::{self, CompiledRegex, RegexFlags};

/// Work one call may do, standing in for MySQL's `regexp_time_limit`.
const BUDGET: u64 = 50_000_000;

struct Search {
    regex: Rc<CompiledRegex>,
    text: Vec<char>,
    binary: bool,
    budget: u64,
}

fn incorrect_arguments(call: &Call<'_, '_, '_, '_, '_>, detail: &str) -> SqlError {
    let name = call.name.to_ascii_lowercase();
    SqlError::new(
        ErrorCategory::TypeError,
        1210,
        "HY000",
        format!("Incorrect arguments to {name}{detail}"),
        Some(call.span),
    )
}

fn out_of_bounds(span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::RangeOverflow,
        3686,
        "HY000",
        "Index out of bounds in regular expression search.",
        Some(span),
    )
}

fn chars_of(s: &Str) -> Vec<char> {
    if s.binary {
        s.bytes.iter().map(|&b| char::from(b)).collect()
    } else {
        String::from_utf8_lossy(&s.bytes).chars().collect()
    }
}

fn bytes_from(chars: &[char], binary: bool) -> Vec<u8> {
    if binary {
        chars.iter().map(|&c| u32::from(c) as u8).collect()
    } else {
        chars.iter().collect::<String>().into_bytes()
    }
}

impl Search {
    /// Compiles the pattern of the call; `match_type` is the index of that argument.
    fn new(
        call: &mut Call<'_, '_, '_, '_, '_>,
        subject: &Str,
        pattern: &Str,
        match_type: usize,
    ) -> Result<Option<Self>, SqlError> {
        let mut mode = None;
        if call.args.len() > match_type {
            match call.string(match_type)? {
                Some(s) => mode = Some(String::from_utf8_lossy(&s.bytes).into_owned()),
                None => return Ok(None),
            }
        }
        if subject.binary != pattern.binary {
            let name = call.name.to_ascii_lowercase();
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                3995,
                "HY000",
                format!("Character set 'binary' cannot be used in conjunction in call to {name}."),
                Some(call.span),
            ));
        }
        let types = call.arg_types()?;
        let collation =
            resolve_binary_collation(types[0].collation, types[1].collation, Some(call.span))?;
        let ci = collation.collation.is_ci() && !subject.binary;
        let flags = RegexFlags::from_collation_and_match_type(ci, mode.as_deref(), Some(call.span))
            .map_err(|_| incorrect_arguments(call, ""))?;
        let pattern: String = chars_of(pattern).into_iter().collect();
        Ok(Some(Self {
            regex: regex::compiled(&pattern, flags, true, Some(call.span))?,
            text: chars_of(subject),
            binary: subject.binary,
            budget: BUDGET,
        }))
    }

    /// The match from `from` that follows the one that ended at `last_end`.
    fn find(
        &mut self,
        from: usize,
        last_end: usize,
        span: Span,
    ) -> Result<Option<Vec<usize>>, SqlError> {
        self.regex
            .find(&self.text, from, last_end, &mut self.budget)
            .map_err(|failure| failure.error(Some(span)))
    }

    /// The `occurrence`th match from `from`.
    fn nth(
        &mut self,
        mut from: usize,
        occurrence: i128,
        span: Span,
    ) -> Result<Option<Vec<usize>>, SqlError> {
        let mut left = occurrence.max(1);
        let mut last_end = 0;
        while from <= self.text.len() {
            let Some(m) = self.find(from, last_end, span)? else {
                break;
            };
            left -= 1;
            if left == 0 {
                return Ok(Some(m));
            }
            (from, last_end) = (after(&m), m[1]);
        }
        Ok(None)
    }
}

/// Where the search after the match `m` starts.
fn after(m: &[usize]) -> usize {
    if m[1] == m[0] { m[1] + 1 } else { m[1] }
}

/// Appends the replacement for the match `m`, expanding `$n` and `\x`.
fn expand(
    out: &mut Vec<char>,
    replacement: &[char],
    text: &[char],
    m: &[usize],
    groups: usize,
    span: Span,
) -> Result<(), SqlError> {
    let mut rest = replacement.iter().copied().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\\' => out.extend(rest.next()),
            '$' => {
                let digit = |c: Option<&char>| c.and_then(|c| c.to_digit(10));
                let Some(first) = digit(rest.peek()) else {
                    return Err(SqlError::new(
                        ErrorCategory::TypeError,
                        3887,
                        "HY000",
                        "A capture group has an invalid name.",
                        Some(span),
                    ));
                };
                rest.next();
                let mut n = first as usize;
                if n > groups {
                    return Err(out_of_bounds(span));
                }
                // Further digits belong to the number while there is such a group.
                while let Some(d) = digit(rest.peek()) {
                    if n * 10 + d as usize > groups {
                        break;
                    }
                    n = n * 10 + d as usize;
                    rest.next();
                }
                if m[2 * n] != usize::MAX {
                    out.extend_from_slice(&text[m[2 * n]..m[2 * n + 1]]);
                }
            }
            c => out.push(c),
        }
    }
    Ok(())
}

/// The integer argument `i`, or `default` when absent; `None` if it is `NULL`.
fn optional(
    call: &mut Call<'_, '_, '_, '_, '_>,
    i: usize,
    default: i128,
) -> Result<Option<i128>, SqlError> {
    if call.args.len() > i {
        call.int_arg(i)
    } else {
        Ok(Some(default))
    }
}

/// The position argument of `REGEXP_SUBSTR` and `REGEXP_REPLACE`.
fn position(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result<Option<i128>, SqlError> {
    let pos = optional(call, i, 1)?;
    if pos.is_some_and(|pos| pos < 1) {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            1583,
            "42000",
            format!(
                "Incorrect parameters in the call to native function '{}'",
                call.name.to_ascii_lowercase()
            ),
            Some(call.span),
        ));
    }
    Ok(pos)
}

/// The start of the search from the 1-based position argument, which may be at most `last`.
fn start(pos: i128, last: usize, span: Span) -> Result<usize, SqlError> {
    match usize::try_from(pos) {
        Ok(pos) if (1..=last.max(1)).contains(&pos) => Ok(pos - 1),
        _ => Err(out_of_bounds(span)),
    }
}

fn instr(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let (Some(subject), Some(pattern)) = (call.string(0)?, call.string(1)?) else {
        return Ok(EvalValue::Null);
    };
    let (Some(pos), Some(occurrence), Some(end)) = (
        optional(call, 2, 1)?,
        optional(call, 3, 1)?,
        optional(call, 4, 0)?,
    ) else {
        return Ok(EvalValue::Null);
    };
    if !(0..=1).contains(&end) {
        return Err(incorrect_arguments(call, ": return_option must be 1 or 0."));
    }
    let Some(mut search) = Search::new(call, &subject, &pattern, 5)? else {
        return Ok(EvalValue::Null);
    };
    // MySQL takes any position in an empty text.
    if !search.text.is_empty() {
        let from = start(pos, search.text.len(), call.span)?;
        // It anchors `^` at the position `REGEXP_INSTR` starts from, unlike the other two.
        search.text.drain(..from);
    }
    Ok(EvalValue::Int(
        match search.nth(0, occurrence, call.span)? {
            Some(m) => pos + m[end as usize] as i128,
            None => 0,
        },
    ))
}

fn substr(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let pos = position(call, 2)?;
    let (Some(subject), Some(pattern)) = (call.string(0)?, call.string(1)?) else {
        return Ok(EvalValue::Null);
    };
    let (Some(pos), Some(occurrence)) = (pos, optional(call, 3, 1)?) else {
        return Ok(EvalValue::Null);
    };
    let Some(mut search) = Search::new(call, &subject, &pattern, 4)? else {
        return Ok(EvalValue::Null);
    };
    let from = start(pos, search.text.len() + 1, call.span)?;
    Ok(match search.nth(from, occurrence, call.span)? {
        Some(m) => string_value(
            search.binary,
            bytes_from(&search.text[m[0]..m[1]], search.binary),
        ),
        None => EvalValue::Null,
    })
}

fn replace(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let pos = position(call, 3)?;
    let (Some(subject), Some(pattern), Some(replacement)) =
        (call.string(0)?, call.string(1)?, call.string(2)?)
    else {
        return Ok(EvalValue::Null);
    };
    let (Some(pos), Some(occurrence)) = (pos, optional(call, 4, 0)?) else {
        return Ok(EvalValue::Null);
    };
    let Some(mut search) = Search::new(call, &subject, &pattern, 5)? else {
        return Ok(EvalValue::Null);
    };
    let mut from = start(pos, search.text.len() + 1, call.span)?;
    if search.text.is_empty() {
        return Ok(string_value(search.binary, Vec::new()));
    }
    let replacement = chars_of(&replacement);
    // 0 replaces every match; a negative number means the first.
    let wanted = if occurrence < 0 { 1 } else { occurrence };
    let mut out = Vec::new();
    let (mut copied, mut seen, mut last_end) = (0, 0, 0);
    while from <= search.text.len() {
        let Some(m) = search.find(from, last_end, call.span)? else {
            break;
        };
        seen += 1;
        if wanted == 0 || seen == wanted {
            out.extend_from_slice(&search.text[copied..m[0]]);
            let groups = search.regex.groups();
            expand(&mut out, &replacement, &search.text, &m, groups, call.span)?;
            copied = m[1];
            if call.too_large(out.len() as u128) {
                return Ok(EvalValue::Null);
            }
            if wanted != 0 {
                break;
            }
        }
        (from, last_end) = (after(&m), m[1]);
    }
    out.extend_from_slice(&search.text[copied..]);
    let out = bytes_from(&out, search.binary);
    if call.too_large(out.len() as u128) {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(search.binary, out))
}

const REGEXP: Function = Function {
    min_args: 2,
    collation: CollationRule::Text(|i| i < 2),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["REGEXP_INSTR"],
        max_args: 6,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(21, false)),
        eval: instr,
        ..REGEXP
    },
    Function {
        names: &["REGEXP_SUBSTR"],
        max_args: 5,
        result: |args| {
            let chars = u64::from(args[0].chars());
            Ok(text_result(args[0].is_binary(), chars, false))
        },
        eval: substr,
        ..REGEXP
    },
    Function {
        names: &["REGEXP_REPLACE"],
        min_args: 3,
        max_args: 6,
        collation: CollationRule::Text(|i| i < 3),
        result: |args| {
            let mut out = text_result(args[0].is_binary(), 1 << 26, false);
            out.mysql_type = Some(251);
            Ok(out)
        },
        eval: replace,
        ..REGEXP
    },
];
