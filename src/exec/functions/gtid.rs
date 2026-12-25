//! The functions for sets of global transaction identifiers. This server gives none to its
//! transactions, but the functions only compute with the sets that they are given.

use std::collections::BTreeMap;

use super::string::{string_value, text_result};
use super::*;

/// One more than the greatest number that a transaction can have.
const END: i64 = i64::MAX;

const UUID_LEN: usize = 36;
const MAX_TAG_LEN: usize = 32;

/// Ranges of numbers with their ends, in order and not touching each other.
type Ranges = Vec<(i64, i64)>;

/// The numbers for each server and tag, both in lower case. The tag can be empty.
#[derive(Debug, Default, PartialEq, Eq)]
struct GtidSet(BTreeMap<(String, String), Ranges>);

struct Reader<'s>(&'s [u8]);

impl<'s> Reader<'s> {
    fn skip_spaces(&mut self) {
        // As `isspace` in C, which includes the vertical tab.
        let is_space = |b: &u8| matches!(b, b' ' | b'\t'..=b'\r');
        let spaces = self.0.iter().take_while(|b| is_space(b)).count();
        self.0 = &self.0[spaces..];
    }

    fn eat(&mut self, byte: u8) -> bool {
        match self.0.split_first() {
            Some((&first, rest)) if first == byte => {
                self.0 = rest;
                true
            }
            _ => false,
        }
    }

    fn uuid(&mut self) -> Option<String> {
        let (uuid, rest) = self.0.split_at_checked(UUID_LEN)?;
        let is_uuid = uuid.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
        self.0 = rest;
        is_uuid.then(|| lower(uuid))
    }

    fn tag(&mut self) -> Option<String> {
        let is_part = |b: &&u8| b.is_ascii_alphanumeric() || **b == b'_';
        let len = self.0.iter().take_while(is_part).count();
        let (tag, rest) = self.0.split_at(len);
        self.0 = rest;
        (len <= MAX_TAG_LEN).then(|| lower(tag))
    }

    /// A number as `strtoll` reads it: with a sign, hexadecimal after `0x`, and octal after `0`.
    /// Without digits it is zero.
    fn number(&mut self) -> Option<i64> {
        self.skip_spaces();
        let is_negative = self.eat(b'-');
        if !is_negative {
            self.eat(b'+');
        }
        let radix = match self.0 {
            [b'0', b'x' | b'X', digit, ..] if digit.is_ascii_hexdigit() => {
                self.0 = &self.0[2..];
                16
            }
            [b'0', ..] => 8,
            _ => 10,
        };
        let mut number = Some(0i64);
        while let Some(digit) = (self.0.first()).and_then(|&b| char::from(b).to_digit(radix)) {
            number = number
                .and_then(|n| n.checked_mul(radix.into()))
                .and_then(|n| n.checked_add(digit.into()));
            self.0 = &self.0[1..];
        }
        number.filter(|&n| n < END && (!is_negative || n == 0))
    }
}

fn lower(name: &[u8]) -> String {
    let lower = |&b: &u8| char::from(b.to_ascii_lowercase());
    name.iter().map(lower).collect()
}

impl GtidSet {
    /// `None` if the text is no set.
    fn parse(text: &[u8]) -> Option<Self> {
        let mut set = Self::default();
        let mut rest = Reader(text);
        loop {
            rest.skip_spaces();
            if rest.eat(b',') {
                continue;
            }
            if rest.0.is_empty() {
                break;
            }
            let uuid = rest.uuid()?;
            let mut tag = String::new();
            rest.skip_spaces();
            while rest.eat(b':') {
                rest.skip_spaces();
                if (rest.0.first()).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_') {
                    tag = rest.tag()?;
                } else {
                    let first = rest.number().filter(|&n| n > 0)?;
                    rest.skip_spaces();
                    let last = match rest.eat(b'-') {
                        true => rest.number()?,
                        false => first,
                    };
                    if first <= last {
                        let ranges = set.0.entry((uuid.clone(), tag.clone())).or_default();
                        ranges.push((first, last + 1));
                    }
                }
                rest.skip_spaces();
            }
            if !rest.0.is_empty() && !rest.eat(b',') {
                return None;
            }
        }
        for ranges in set.0.values_mut() {
            join(ranges);
        }
        Some(set)
    }

    fn is_subset_of(&self, other: &Self) -> bool {
        self.0.iter().all(|(owner, ranges)| {
            let others = other.0.get(owner).map_or(&[][..], Vec::as_slice);
            ranges.iter().all(|&(start, end)| {
                let next = others.partition_point(|&(_, other_end)| other_end < end);
                others
                    .get(next)
                    .is_some_and(|&(other_start, _)| other_start <= start)
            })
        })
    }

    fn subtract(&mut self, other: &Self) {
        for (owner, ranges) in &mut self.0 {
            if let Some(others) = other.0.get(owner) {
                *ranges = difference(ranges, others);
            }
        }
        self.0.retain(|_, ranges| !ranges.is_empty());
    }
}

/// Sorts the ranges and joins those that overlap or touch each other.
fn join(ranges: &mut Ranges) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, before| {
        let touches = next.0 <= before.1;
        if touches {
            before.1 = before.1.max(next.1);
        }
        touches
    });
}

fn difference(ranges: &[(i64, i64)], others: &[(i64, i64)]) -> Ranges {
    let mut out = Ranges::new();
    let mut others = others.iter().peekable();
    for &(mut start, end) in ranges {
        while start < end {
            while others.next_if(|other| other.1 <= start).is_some() {}
            match others.peek() {
                Some(&&(other_start, other_end)) if other_start < end => {
                    if start < other_start {
                        out.push((start, other_start));
                    }
                    start = other_end;
                }
                _ => {
                    out.push((start, end));
                    break;
                }
            }
        }
    }
    out
}

impl std::fmt::Display for GtidSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut before: Option<&str> = None;
        for ((uuid, tag), ranges) in &self.0 {
            if before != Some(uuid) {
                if before.is_some() {
                    f.write_str(",\n")?;
                }
                f.write_str(uuid)?;
                before = Some(uuid);
            }
            if !tag.is_empty() {
                write!(f, ":{tag}")?;
            }
            for (start, end) in ranges {
                write!(f, ":{start}")?;
                if end - start > 1 {
                    write!(f, "-{}", end - 1)?;
                }
            }
        }
        Ok(())
    }
}

fn malformed(text: &str, span: Span) -> SqlError {
    let text = &text[..text.floor_char_boundary(200)];
    SqlError::new(
        ErrorCategory::TypeError,
        1772,
        "HY000",
        format!("Malformed GTID set specification '{text}'."),
        Some(span),
    )
}

/// Both sets, or `None` if one is `NULL`.
fn two_sets(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<Option<(GtidSet, GtidSet)>, SqlError> {
    let (Some(one), Some(other)) = (call.string(0)?, call.string(1)?) else {
        return Ok(None);
    };
    let read = |bytes: &[u8]| {
        GtidSet::parse(bytes).ok_or_else(|| {
            malformed(
                &String::from_utf8_lossy(bytes).replace('\u{FFFD}', "?"),
                call.span,
            )
        })
    };
    Ok(Some((read(&one.bytes)?, read(&other.bytes)?)))
}

fn wait_for_executed(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let set = call.string(0)?;
    if call.args.len() > 1 {
        let timeout = call.value(1)?;
        if matches!(timeout, EvalValue::Null) || call.real(1, &timeout) < 0.0 {
            return Err(SqlError::new(
                ErrorCategory::TypeError,
                1210,
                "HY000",
                "Incorrect arguments to WAIT_FOR_EXECUTED_GTID_SET.",
                Some(call.span),
            ));
        }
    }
    if set.is_none() {
        return Err(malformed("NULL", call.span));
    }
    Err(SqlError::new(
        ErrorCategory::Unsupported,
        3062,
        "HY000",
        "Cannot use WAIT_FOR_EXECUTED_GTID_SET when GTID_MODE = OFF.",
        Some(call.span),
    ))
}

/// The type of `GTID_SUBTRACT`: the result can have more ranges than the set that it comes from.
fn difference_type(args: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    let bytes = |i: usize| i64::from(args[i].chars()) * 4;
    let len = bytes(0) + (bytes(1) - UUID_LEN as i64) * 5 / 2;
    let chars = u32::try_from(len / 4).unwrap_or(u32::MAX);
    Ok(text_result(false, u64::from(chars), false))
}

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["GTID_SUBSET"],
        min_args: 2,
        max_args: 2,
        result: |_| Ok(ResultType::int(21, true)),
        eval: |call| {
            Ok(match two_sets(call)? {
                Some((one, other)) => EvalValue::Int(one.is_subset_of(&other).into()),
                None => EvalValue::Null,
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["GTID_SUBTRACT"],
        min_args: 2,
        max_args: 2,
        collation: CollationRule::Text(|_| false),
        result: difference_type,
        eval: |call| {
            Ok(match two_sets(call)? {
                Some((mut one, other)) => {
                    one.subtract(&other);
                    string_value(false, one.to_string().into_bytes())
                }
                None => EvalValue::Null,
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["WAIT_FOR_EXECUTED_GTID_SET"],
        min_args: 1,
        max_args: 2,
        volatile: |_| true,
        check_ok: false,
        result: |_| Ok(ResultType::int(21, false)),
        eval: wait_for_executed,
        ..Function::PURE
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429562";

    fn set(ranges: &str) -> GtidSet {
        GtidSet::parse(format!("{A}:{ranges}").as_bytes()).unwrap()
    }

    #[test]
    fn sets_compute_as_the_numbers_in_them() {
        // Every set of the numbers 1 to 6, as bits.
        let sets: Vec<GtidSet> = (0u32..64)
            .map(|bits| {
                let numbers = (1..=6).filter(|n| bits & 1 << (n - 1) != 0);
                let text: String = numbers.map(|n| format!("{A}:{n},")).collect();
                GtidSet::parse(text.as_bytes()).unwrap()
            })
            .collect();
        for (a, one) in sets.iter().enumerate() {
            for (b, other) in sets.iter().enumerate() {
                assert_eq!(one.is_subset_of(other), a & !b == 0, "{one} in {other}");
                let mut rest = GtidSet(one.0.clone());
                rest.subtract(other);
                assert_eq!(rest, sets[a & !b], "{one} without {other}");
            }
        }
    }

    #[test]
    fn numbers_are_read_like_in_c() {
        for (text, shown) in [
            ("010", ":8"),
            ("9-0xa", ":9-10"),
            ("+1", ":1"),
            ("5-7:6-10:1:2:3", ":1-3:5-10"),
            ("9223372036854775806", ":9223372036854775806"),
        ] {
            assert_eq!(set(text).to_string(), format!("{A}{shown}"));
        }
        for empty in ["1-", "1-0", "5-3"] {
            assert_eq!(set(empty).to_string(), "");
        }
        for wrong in [
            "",
            "0",
            "-1",
            "08",
            "1:",
            "1 2",
            "9223372036854775807",
            ":1",
            "1-2-3",
        ] {
            assert_eq!(
                GtidSet::parse(format!("{A}:{wrong}").as_bytes()),
                None,
                "{wrong}"
            );
        }
    }
}
