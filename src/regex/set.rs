//! Sets of characters: `[a-z&&[^b]]`, `\w`, `[:alpha:]` and `\p{Script=Greek}`, and which characters
//! are the same without their case.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Characters from the first number up to, but not including, the second one, in order.
pub(super) type Ranges = [(u32, u32)];

/// Written by `tools/regex/generate.cjs`, which describes it.
static PROPERTIES: &str = include_str!("properties.txt");

struct Property {
    numbers: &'static str,
    ranges: OnceLock<Box<Ranges>>,
}

struct Properties {
    all: Vec<Property>,
    /// The place in `all` for each name; a script has a `=` before it.
    names: HashMap<&'static str, usize>,
}

fn properties() -> &'static Properties {
    static CELL: OnceLock<Properties> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut all = Vec::new();
        let mut names = HashMap::new();
        for line in PROPERTIES.lines().skip(1) {
            let (line_names, numbers) = line.split_once(' ').unwrap_or((line, ""));
            for name in line_names.split(',') {
                names.entry(name).or_insert(all.len());
            }
            all.push(Property {
                numbers,
                ranges: OnceLock::new(),
            });
        }
        Properties { all, names }
    })
}

/// The characters with the property `name`.
fn ranges(name: &str) -> Option<&'static Ranges> {
    let known = properties();
    let property = &known.all[*known.names.get(name)?];
    Some(property.ranges.get_or_init(|| {
        let mut out = Vec::new();
        let mut at = 0;
        let mut numbers = property
            .numbers
            .split(' ')
            .map(|n| u32::from_str_radix(n, 36).unwrap_or(0));
        while let (Some(without), Some(with)) = (numbers.next(), numbers.next()) {
            at += without;
            out.push((at, at + with));
            at += with;
        }
        out.into_boxed_slice()
    }))
}

fn contains(ranges: &Ranges, ch: char) -> bool {
    let ch = u32::from(ch);
    let after = ranges.partition_point(|&(first, _)| first <= ch);
    after > 0 && ch < ranges[after - 1].1
}

const LINE_ENDS: &Ranges = &[(0x0a, 0x0e), (0x85, 0x86), (0x2028, 0x202a)];

/// The characters that end a line, other than under the flag `u`.
pub(super) fn is_line_end(ch: char) -> bool {
    matches!(ch, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// The characters that `\b` finds in words.
pub(super) fn is_word(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_alphanumeric() || ch == '_';
    }
    static WORD: OnceLock<Vec<&'static Ranges>> = OnceLock::new();
    WORD.get_or_init(word).iter().any(|r| contains(r, ch))
}

/// The characters that `\b` looks past: accents and invisible marks.
pub(super) fn is_mark(ch: char) -> bool {
    static MARKS: OnceLock<Vec<&'static Ranges>> = OnceLock::new();
    !ch.is_ascii()
        && MARKS
            .get_or_init(|| union(&["graphemeextend", "cf"]))
            .iter()
            .any(|r| contains(r, ch))
}

fn union(names: &[&str]) -> Vec<&'static Ranges> {
    names.iter().filter_map(|name| ranges(name)).collect()
}

fn word() -> Vec<&'static Ranges> {
    let mut out = union(&["alphabetic", "mn", "mc", "me", "nd", "pc"]);
    out.push(&[(0x200c, 0x200e)]);
    out
}

/// The categories that a name of one letter stands for.
fn categories(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "l" | "letter" => &["lu", "ll", "lt", "lm", "lo"],
        "lc" | "casedletter" => &["lu", "ll", "lt"],
        "m" | "mark" | "combiningmark" => &["mn", "mc", "me"],
        "n" | "number" => &["nd", "nl", "no"],
        "p" | "punctuation" | "punct" => &["pc", "pd", "ps", "pe", "pi", "pf", "po"],
        "s" | "symbol" => &["sm", "sc", "sk", "so"],
        "z" | "separator" => &["zs", "zl", "zp"],
        "digit" => &["nd"],
        "cntrl" => &["cc"],
        _ => return None,
    })
}

const ALL_CATEGORIES: &[&str] = &[
    "lu", "ll", "lt", "lm", "lo", "mn", "mc", "me", "nd", "nl", "no", "pc", "pd", "ps", "pe", "pi",
    "pf", "po", "sm", "sc", "sk", "so", "zs", "zl", "zp", "cc", "cf", "co",
];

#[derive(Debug, Clone)]
pub(super) struct Class {
    any_of: Vec<&'static Ranges>,
    negated: bool,
}

impl Class {
    fn new(any_of: Vec<&'static Ranges>) -> Self {
        Self {
            any_of,
            negated: false,
        }
    }

    pub(super) fn not(mut self) -> Self {
        self.negated = !self.negated;
        self
    }

    /// The class of the escapes `\d \h \s \v \w`, and in upper case of all others.
    pub(super) fn of_escape(letter: char) -> Option<Self> {
        let class = Self::new(match letter.to_ascii_lowercase() {
            'd' => union(&["nd"]),
            'h' => {
                let mut out = union(&["zs"]);
                out.push(&[(9, 10)]);
                out
            }
            's' => union(&["whitespace"]),
            'v' => vec![LINE_ENDS],
            'w' => word(),
            _ => return None,
        });
        Some(if letter.is_ascii_uppercase() {
            class.not()
        } else {
            class
        })
    }

    /// The class `[:name:]` or `\p{name}`.
    pub(super) fn named(name: &str) -> Option<Self> {
        let name: String = name
            .chars()
            .filter(|c| !matches!(c, '_' | '-' | ' '))
            .collect::<String>()
            .to_ascii_lowercase();
        if let Some(name) = name.strip_prefix('^') {
            return Self::named(name).map(Self::not);
        }
        if let Some((property, value)) = name.split_once(['=', ':']) {
            return match property {
                "gc" | "generalcategory" => Self::of_category(value),
                "sc" | "script" => Self::of_script(value),
                _ => {
                    let class = Self::binary(property)?;
                    match value {
                        "y" | "yes" | "t" | "true" => Some(class),
                        "n" | "no" | "f" | "false" => Some(class.not()),
                        _ => None,
                    }
                }
            };
        }
        let find = |name: &str| {
            Self::of_category(name)
                .or_else(|| Self::of_script(name))
                .or_else(|| Self::binary(name))
        };
        find(&name).or_else(|| find(name.strip_prefix("is")?))
    }

    fn of_script(name: &str) -> Option<Self> {
        Some(Self::new(vec![ranges(&format!("={name}"))?]))
    }

    fn of_category(name: &str) -> Option<Self> {
        if let Some(names) = categories(name) {
            return Some(Self::new(union(names)));
        }
        let assigned = || Self::new(union(ALL_CATEGORIES));
        match name {
            "cn" | "unassigned" => return Some(assigned().not()),
            "c" | "other" => {
                let others = ALL_CATEGORIES.iter().filter(|n| !n.starts_with('c'));
                let others: Vec<&str> = others.copied().collect();
                return Some(Self::new(union(&others)).not());
            }
            "cs" | "surrogate" => return Some(Self::new(Vec::new())),
            _ => {}
        }
        // The lines of the categories are the first ones.
        let line = *properties().names.get(name)?;
        (line < ALL_CATEGORIES.len()).then(|| Self::new(vec![ranges(name).unwrap_or(&[])]))
    }

    fn binary(name: &str) -> Option<Self> {
        Some(Self::new(match name {
            "any" => vec![&[(0, 0x11_0000)]],
            "ascii" => vec![&[(0, 0x80)]],
            "assigned" => union(ALL_CATEGORIES),
            "alnum" => union(&["alphabetic", "nd"]),
            "blank" => return Self::of_escape('h'),
            "xdigit" => {
                let mut out = union(&["nd"]);
                out.push(&[
                    (0x41, 0x47),
                    (0x61, 0x67),
                    (0xff21, 0xff27),
                    (0xff41, 0xff47),
                ]);
                out
            }
            "graph" | "print" => {
                let others = ALL_CATEGORIES.iter().filter(|n| {
                    **n != "cc" && (!n.starts_with('z') || **n == "zs" && name == "print")
                });
                let others: Vec<&str> = others.copied().collect();
                union(&others)
            }
            _ => vec![ranges(name)?],
        }))
    }

    fn matches(&self, ch: char, ignores_case: bool) -> bool {
        let has = |ch: char| self.any_of.iter().any(|r| contains(r, ch));
        let found = if ignores_case {
            variants(ch, has)
        } else {
            has(ch)
        };
        found != self.negated
    }
}

#[derive(Debug, Clone)]
pub(super) enum Item {
    Range(char, char),
    Class(Class),
    Set(Set),
    And(Vec<Item>, Vec<Item>),
    Without(Vec<Item>, Vec<Item>),
}

impl Item {
    fn matches(&self, ch: char, ignores_case: bool) -> bool {
        let any = |items: &[Self]| items.iter().any(|i| i.matches(ch, ignores_case));
        match self {
            Self::Range(first, last) => (*first..=*last).contains(&ch),
            Self::Class(class) => class.matches(ch, ignores_case),
            Self::Set(set) => set.matches(ch),
            Self::And(a, b) => any(a) && any(b),
            Self::Without(a, b) => any(a) && !any(b),
        }
    }
}

/// What stands in brackets.
#[derive(Debug, Clone)]
pub(super) struct Set {
    items: Vec<Item>,
    negated: bool,
    ignores_case: bool,
    /// A bit for each ASCII character that is in the set.
    ascii: u128,
}

impl Set {
    pub(super) fn new(items: Vec<Item>, negated: bool, ignores_case: bool) -> Self {
        let mut set = Self {
            items,
            negated,
            ignores_case,
            ascii: 0,
        };
        for code in 0..128_u8 {
            if set.find(char::from(code)) {
                set.ascii |= 1 << code;
            }
        }
        set
    }

    pub(super) fn of(class: Class, ignores_case: bool) -> Self {
        Self::new(vec![Item::Class(class)], false, ignores_case)
    }

    fn find(&self, ch: char) -> bool {
        let has = |ch: char| self.items.iter().any(|i| i.matches(ch, self.ignores_case));
        let found = if self.ignores_case {
            variants(ch, has)
        } else {
            has(ch)
        };
        found != self.negated
    }

    #[inline]
    pub(super) fn matches(&self, ch: char) -> bool {
        if ch.is_ascii() {
            self.ascii >> u32::from(ch) & 1 == 1
        } else {
            self.find(ch)
        }
    }
}

/// The character that stands for all that differ from `ch` only in case.
pub(super) fn fold(ch: char) -> char {
    if ch.is_ascii() {
        return ch.to_ascii_lowercase();
    }
    match ch {
        // These are no variants of `i`.
        'ı' | 'İ' => return ch,
        // They have no upper case that is one character.
        '\u{1fd3}' => return '\u{390}',
        '\u{1fe3}' => return '\u{3b0}',
        '\u{fb05}' => return '\u{fb06}',
        _ => {}
    }
    let only = |mut chars: std::iter::Peekable<_>, other| match (chars.next(), chars.next()) {
        (Some(ch), None) => ch,
        _ => other,
    };
    let upper = only(
        ch.to_uppercase().collect::<Vec<_>>().into_iter().peekable(),
        ch,
    );
    only(
        upper
            .to_lowercase()
            .collect::<Vec<_>>()
            .into_iter()
            .peekable(),
        upper,
    )
}

/// Whether `test` holds for `ch` or a character that differs from it only in case.
fn variants(ch: char, test: impl Fn(char) -> bool) -> bool {
    if test(ch) {
        return true;
    }
    match ch {
        'k' | 'K' if test('\u{212a}') => return true,
        's' | 'S' if test('\u{17f}') => return true,
        _ if ch.is_ascii() => {
            return test(ch.to_ascii_lowercase()) || test(ch.to_ascii_uppercase());
        }
        _ => {}
    }
    static VARIANTS: OnceLock<HashMap<char, Vec<char>>> = OnceLock::new();
    let all = VARIANTS.get_or_init(|| {
        let mut all: HashMap<char, Vec<char>> = HashMap::new();
        for &(first, end) in ranges("cased").unwrap_or(&[]) {
            for ch in (first..end).filter_map(char::from_u32) {
                all.entry(fold(ch)).or_default().push(ch);
            }
        }
        all
    });
    all.get(&fold(ch))
        .is_some_and(|others| others.iter().any(|&other| test(other)))
}

/// The characters whose case takes several characters away, such as `ß` for `ss`, and these.
pub(super) fn expansions() -> &'static [(char, Vec<char>)] {
    static CELL: OnceLock<Vec<(char, Vec<char>)>> = OnceLock::new();
    CELL.get_or_init(|| {
        ('\u{df}'..='\u{1fff}')
            .chain('\u{fb00}'..='\u{fb17}')
            .filter_map(|ch| {
                let long: Vec<char> = ch
                    .to_uppercase()
                    .flat_map(char::to_lowercase)
                    .map(fold)
                    .collect();
                (long.len() > 1).then_some((ch, long))
            })
            .chain([('ẞ', vec!['s', 's'])])
            .collect()
    })
}

/// Appends `ch` without its case, as several characters if need be.
pub(super) fn fold_all(ch: char, out: &mut Vec<char>) {
    if !ch.is_ascii()
        && let Some((_, long)) = expansions().iter().find(|(short, _)| *short == ch)
    {
        out.extend(long);
    } else {
        out.push(fold(ch));
    }
}
