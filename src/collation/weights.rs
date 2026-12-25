//! The weights that MySQL 8.4 gives to characters, and keys made of them.
//!
//! `tools/collations/generate.cjs` reads the weights from a MySQL and explains the files that are
//! parsed here, each once and only when a collation is used with other characters than ASCII ones of
//! `utf8mb4_general_ci`.
//!
//! A key holds a weight in as few bytes as its place in the order allows: the weights of the ASCII
//! characters have one byte, which is odd, so there is room for the weights between two of them. No
//! weight starts with a byte below 2, and none starts like another one, so the keys of two strings
//! compare like their weights, and the key of a prefix is a prefix of the key.
//!
//! Hangul syllables weigh as much as the two or three letters they are made of. A vowel after a
//! leading consonant and a trailing consonant after a vowel have one byte too, between those that other
//! weights start with in this place.

use std::sync::OnceLock;

/// The first byte of a weight that no character has: the end of a level.
const END: u8 = 0;

/// The lowest weight of the characters without weights of their own. Another number follows it.
const IMPLICIT: u16 = 0xFB00;
/// U+FFFD, or in `utf8mb4_unicode_ci` any character above U+FFFF. The only one above [`IMPLICIT`]
/// that is a weight by itself.
const REPLACEMENT: u16 = 0xFFFD;
const DEFAULT_LEAD: u16 = 0xFBC0;
const TANGUT_LEAD: u16 = 0xFB00;
const TANGUT_FIRST: u32 = 0x1_7000;

const SECONDARY: u16 = 0x20;
const TERTIARY: u8 = 2;

/// What an entry of [`Uca::entry`] is, in its lowest byte. Other entries are a character with one
/// weight on each level: the first in the upper two bytes, then the second less [`SECONDARY`], and
/// the third.
const IGNORED: u32 = 0;
const HANGUL: u32 = 0xFD;
const LEAD: u32 = 0xFE;
const LIST: u32 = 0xFF;

const HANGUL_FIRST: u32 = 0xAC00;
/// The letters of syllables. The weights of each kind follow each other, and all of the last two
/// kinds have [`JAMO_HIGH`] as their upper byte.
const LEADING: std::ops::RangeInclusive<u32> = 0x1100..=0x1112;
const VOWELS: std::ops::RangeInclusive<u32> = 0x1161..=0x1175;
const TRAILING: std::ops::RangeInclusive<u32> = 0x11A8..=0x11C2;

#[derive(Debug)]
struct List {
    primary: Box<[u16]>,
    secondary: Box<[u16]>,
    tertiary: Box<[u8]>,
    /// The first list with the same `primary`, or the weight if there is only one.
    class: u32,
    /// The first list that is the same on all levels.
    same: u32,
}

/// The weights of a collation with the Unicode collation algorithm.
#[derive(Debug)]
pub(super) struct Uca {
    pages: Box<[u16]>,
    entries: Vec<u32>,
    lists: Vec<List>,
    /// The key byte of each ASCII character; 0 if it is ignored.
    pub(super) ascii: [u8; 128],
    /// The third weight of each ASCII character; 0 if it is ignored.
    ascii_cases: [u8; 128],
    /// By weight up to that of `z`: the byte of the ASCII character with it, or the even byte that
    /// weights between two ASCII characters start with.
    lead: Vec<u8>,
    /// The weights of [`LEADING`], [`VOWELS`] and [`TRAILING`] if syllables are made of them.
    jamo: Option<[std::ops::Range<u16>; 3]>,
    /// Characters above U+FFFF have no weights of their own, but all the same one.
    is_basic: bool,
}

pub(super) fn uca_0900() -> &'static Uca {
    static TABLE: OnceLock<Uca> = OnceLock::new();
    TABLE.get_or_init(|| Uca::parse(include_str!("weights_0900.txt")))
}

pub(super) fn uca_unicode() -> &'static Uca {
    static TABLE: OnceLock<Uca> = OnceLock::new();
    TABLE.get_or_init(|| Uca::parse(include_str!("weights_unicode.txt")))
}

fn hex(text: &str) -> u32 {
    u32::from_str_radix(text, 16).expect("a hexadecimal number")
}

fn numbers(text: Option<&str>, default: u16) -> Vec<u16> {
    match text {
        None => vec![default],
        Some("") => Vec::new(),
        Some(list) => list.split(',').map(|n| hex(n) as u16).collect(),
    }
}

fn range(text: &str) -> std::ops::RangeInclusive<u32> {
    match text.split_once('-') {
        Some((first, last)) => hex(first)..=hex(last),
        None => hex(text)..=hex(text),
    }
}

impl Uca {
    fn parse(text: &str) -> Self {
        const PAGE: usize = 256;
        let default = u32::from(DEFAULT_LEAD) << 16 | LEAD;
        let mut table = Self {
            pages: vec![0; 0x11_0000 / PAGE].into(),
            entries: vec![default; PAGE],
            lists: Vec::new(),
            ascii: [0; 128],
            ascii_cases: [0; 128],
            lead: Vec::new(),
            jamo: None,
            is_basic: false,
        };
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split(' ');
            let chars = range(fields.next().expect("a range"));
            let what = fields.next().expect("weights");
            let (entry, step) = match what.as_bytes().first() {
                Some(b'@') => (hex(&what[1..]) << 16 | LEAD, 0),
                Some(b'!') => (HANGUL, 0),
                Some(b'-') => (IGNORED, 0),
                _ => {
                    let (what, step) = match what.strip_suffix('+') {
                        Some(what) => (what, 1 << 16),
                        None => (what, 0),
                    };
                    let primary = numbers(Some(what), 0);
                    let secondary = numbers(fields.next(), SECONDARY);
                    let tertiary = numbers(fields.next(), u16::from(TERTIARY));
                    let entry = match (&primary[..], &secondary[..], &tertiary[..]) {
                        (&[p], &[s], &[t]) => {
                            u32::from(p) << 16 | u32::from(s - SECONDARY) << 8 | u32::from(t)
                        }
                        _ => table.list(primary, secondary, &tertiary),
                    };
                    (entry, step)
                }
            };
            for (i, c) in chars.enumerate() {
                let page = c as usize / PAGE;
                if table.pages[page] == 0 {
                    table.pages[page] = (table.entries.len() / PAGE) as u16;
                    table.entries.resize(table.entries.len() + PAGE, default);
                }
                let at = usize::from(table.pages[page]) * PAGE + c as usize % PAGE;
                table.entries[at] = entry + step * i as u32;
            }
        }
        table.fill_ascii();
        table.is_basic = table.entry(0x1_0000) == table.entry(0x10_FFFF);
        if table.entry(HANGUL_FIRST) == HANGUL {
            table.jamo = Some([LEADING, VOWELS, TRAILING].map(|letters| {
                let weight = |c| (table.entry(c) >> 16) as u16;
                weight(*letters.start())..weight(*letters.end()) + 1
            }));
        }
        table
    }

    fn list(&mut self, primary: Vec<u16>, secondary: Vec<u16>, tertiary: &[u16]) -> u32 {
        let index = self.lists.len() as u32;
        let class = match primary[..] {
            [] => IGNORED,
            [one] => u32::from(one) << 16,
            _ => self
                .lists
                .iter()
                .find(|list| *list.primary == primary[..])
                .map_or(index << 8 | LIST, |list| list.class),
        };
        let mut list = List {
            primary: primary.into(),
            secondary: secondary.into(),
            tertiary: tertiary.iter().map(|&t| t as u8).collect(),
            class,
            same: index << 8 | LIST,
        };
        let first = self.lists.iter().find(|other| {
            other.primary == list.primary
                && other.secondary == list.secondary
                && other.tertiary == list.tertiary
        });
        if let Some(first) = first {
            list.same = first.same;
        }
        self.lists.push(list);
        index << 8 | LIST
    }

    fn fill_ascii(&mut self) {
        let mut weights: Vec<u16> = (0..128)
            .map(|c| (self.entry(c) >> 16) as u16)
            .filter(|&p| p != 0)
            .collect();
        weights.sort_unstable();
        weights.dedup();
        let last = *weights.last().expect("ASCII characters have weights");
        self.lead = (0..=last)
            .map(|p| match weights.binary_search(&p) {
                Ok(rank) => 2 * rank as u8 + 3,
                Err(rank) => 2 * rank as u8 + 2,
            })
            .collect();
        for c in 0..128 {
            let entry = self.entry(c);
            let p = entry >> 16;
            if p != 0 {
                self.ascii[c as usize] = self.lead[p as usize];
                self.ascii_cases[c as usize] = entry as u8;
            }
        }
    }

    #[inline]
    fn entry(&self, c: u32) -> u32 {
        self.entries[usize::from(self.pages[c as usize >> 8]) << 8 | (c & 0xFF) as usize]
    }

    /// Calls `each` with the weights of the first level: a weight in the upper two bytes, and the
    /// number that follows it for a character without weights of its own.
    #[inline]
    pub(super) fn primaries(&self, c: char, each: &mut impl FnMut(u32)) {
        let c = u32::from(c);
        let entry = self.entry(c);
        match entry & 0xFF {
            IGNORED => {}
            LIST => pair_up(&self.lists[(entry >> 8) as usize].primary, each),
            LEAD => each(implicit((entry >> 16) as u16, c)),
            HANGUL => jamo(c, |part| each(self.entry(part) & 0xFFFF_0000)),
            _ => each(entry & 0xFFFF_0000),
        }
    }

    /// Calls `each` with the weights of the second and third level.
    fn accents(&self, c: char, each: &mut impl FnMut(u16, u8)) {
        let c = u32::from(c);
        let entry = self.entry(c);
        let mut single = |entry: u32| each((entry >> 8 & 0xFF) as u16 + SECONDARY, entry as u8);
        match entry & 0xFF {
            IGNORED => {}
            LEAD => each(SECONDARY, TERTIARY),
            HANGUL => jamo(c, |part| single(self.entry(part))),
            LIST => {
                let list = &self.lists[(entry >> 8) as usize];
                for (&s, &t) in list.secondary.iter().zip(&list.tertiary) {
                    each(s, t);
                }
            }
            _ => single(entry),
        }
    }

    /// What the character is equal to in `LIKE`, where MySQL compares character by character: a
    /// character without weights of its own only to itself, although it can be equal to another
    /// one as a string.
    pub(super) fn class(&self, c: char, all_levels: bool) -> u32 {
        let c = u32::from(c);
        let entry = self.entry(c);
        match entry & 0xFF {
            LEAD | HANGUL => c << 8 | LEAD,
            _ if self.is_basic && c > 0xFFFF => c << 8 | LEAD,
            LIST if all_levels => self.lists[(entry >> 8) as usize].same,
            LIST => self.lists[(entry >> 8) as usize].class,
            IGNORED => entry,
            _ if all_levels => entry,
            _ => entry & 0xFFFF_0000,
        }
    }

    /// Appends the key bytes of a weight that [`Self::primaries`] gave.
    #[inline]
    pub(super) fn push(&self, weight: u32, out: &mut Vec<u8>) {
        let p = (weight >> 16) as u16;
        if let Some(&lead) = self.lead.get(usize::from(p)) {
            out.push(lead);
            if lead & 1 == 0 {
                out.extend_from_slice(&p.to_be_bytes());
            }
            return;
        }
        let [high, low] = p.to_be_bytes();
        if p < IMPLICIT {
            // At most 0xEF, which a test checks.
            out.extend_from_slice(&[150 + (high - (self.lead.len() >> 8) as u8), low]);
            return;
        }
        match p {
            REPLACEMENT => {
                out.push(0xFE);
                return;
            }
            0xFB00 => out.push(0xF0),
            0xFB40 => out.push(0xF1),
            0xFB41 => out.push(0xF2),
            0xFB80 => out.push(0xF3),
            0xFB84 => out.push(0xF4),
            0xFB85 => out.push(0xF5),
            _ => out.extend_from_slice(&[0xF6, low]),
        }
        out.extend_from_slice(&(weight as u16).to_be_bytes());
    }

    /// Appends the bytes of the first level.
    pub(super) fn push_text(&self, text: &str, out: &mut Vec<u8>) {
        if text.is_ascii() {
            let start = out.len();
            out.extend(text.bytes().map(|b| self.ascii[usize::from(b & 0x7F)]));
            if out[start..].contains(&0) {
                let keys = out.split_off(start);
                out.extend(keys.into_iter().filter(|&key| key != 0));
            }
            return;
        }
        out.reserve(text.len());
        let mut last = 0;
        for c in text.chars() {
            if c.is_ascii() {
                let byte = self.ascii[c as usize];
                if byte != 0 {
                    out.push(byte);
                    last = 0;
                }
            } else {
                self.primaries(c, &mut |weight| {
                    self.push_after(last, weight, out);
                    last = (weight >> 16) as u16;
                });
            }
        }
    }

    /// Appends the key bytes of a weight that follows the weight `last`.
    #[inline]
    fn push_after(&self, last: u16, weight: u32, out: &mut Vec<u8>) {
        let start = out.len();
        self.push(weight, out);
        let Some([leading, vowels, trailing]) = &self.jamo else {
            return;
        };
        let short = if leading.contains(&last) {
            vowels
        } else if vowels.contains(&last) {
            trailing
        } else {
            return;
        };
        let p = (weight >> 16) as u16;
        if p < short.start || p >= IMPLICIT {
            return;
        }
        if short.contains(&p) {
            out[start] += (p - short.start) as u8 + 1;
            out.truncate(start + 1);
        } else {
            out[start] += short.len() as u8 + 1;
        }
    }

    /// Appends the second and third level. A weight of the first level always has the lowest
    /// weights on the others, and no weight without the first one has them, so the number of
    /// lowest weights at the end is known and they are left out.
    pub(super) fn push_accents(&self, text: &str, out: &mut Vec<u8>) {
        out.push(END);
        if !text.is_ascii() {
            let mut level = Level::default();
            for c in text.chars() {
                self.accents(c, &mut |s, _| level.push((s - SECONDARY) as u8, out));
            }
        }
        out.push(END);
        let mut level = Level::default();
        if text.is_ascii() {
            for b in text.bytes() {
                match self.ascii_case(b) {
                    0 => {}
                    t => level.push(t - TERTIARY, out),
                }
            }
            return;
        }
        for c in text.chars() {
            self.accents(c, &mut |_, t| level.push(t - TERTIARY, out));
        }
    }

    /// A character for a weight of `c`: the lower case ASCII one that has it, `c` itself if it has no
    /// weights of its own, and otherwise one for private use.
    pub(super) fn character(&self, c: char, weight: u32) -> char {
        let p = weight >> 16;
        if weight & 0xFFFF != 0 {
            return c;
        }
        let ascii = self.lead.get(p as usize).and_then(|&lead| {
            (0..128_u8)
                .rev()
                .find(|&b| self.ascii[usize::from(b)] == lead)
        });
        match ascii {
            Some(byte) => byte.into(),
            None => char::from_u32(0xF_0000 + p).unwrap_or(c),
        }
    }

    /// The third weight of an ASCII character.
    #[inline]
    pub(super) fn ascii_case(&self, byte: u8) -> u8 {
        self.ascii_cases[usize::from(byte & 0x7F)]
    }

    /// The weights as MySQL's `WEIGHT_STRING` has them, `levels` of them.
    pub(super) fn weight_string(&self, text: &str, levels: usize, out: &mut Vec<u16>) {
        for c in text.chars() {
            self.primaries(c, &mut |weight| {
                out.push((weight >> 16) as u16);
                if weight as u16 != 0 {
                    out.push(weight as u16);
                }
            });
        }
        if levels > 1 {
            for level in 0..2 {
                out.push(0);
                for c in text.chars() {
                    self.accents(c, &mut |s, t| {
                        out.push(if level == 0 { s } else { t.into() });
                    });
                }
            }
        }
    }
}

/// Writes the weights of the second or third level, of which most are the lowest one.
#[derive(Default)]
struct Level {
    lowest: usize,
}

impl Level {
    /// The most lowest weights in one byte.
    const RUN: u8 = 0x80;
    /// The first byte of a higher weight above this has two bytes.
    const LONG: u8 = 0xFE;

    /// Appends a weight, as its distance from the lowest one.
    #[inline]
    fn push(&mut self, weight: u8, out: &mut Vec<u8>) {
        if weight == 0 {
            self.lowest += 1;
            return;
        }
        // What follows a run is higher, so the longer one of two runs is the lower one.
        while self.lowest > 0 {
            let run = self.lowest.min(Self::RUN.into());
            out.push(Self::RUN + 1 - run as u8);
            self.lowest -= run;
        }
        if weight < Self::LONG - Self::RUN {
            out.push(Self::RUN + weight);
        } else {
            out.extend_from_slice(&[Self::LONG, weight]);
        }
    }
}

#[inline]
fn implicit(lead: u16, c: u32) -> u32 {
    if lead == TANGUT_LEAD {
        return u32::from(lead) << 16 | (c - TANGUT_FIRST) | 0x8000;
    }
    (u32::from(lead) + (c >> 15)) << 16 | (c & 0x7FFF) | 0x8000
}

fn pair_up(weights: &[u16], each: &mut impl FnMut(u32)) {
    let mut weights = weights.iter();
    while let Some(&p) = weights.next() {
        let after = if p >= IMPLICIT && p != REPLACEMENT {
            weights.next().copied().unwrap_or(0)
        } else {
            0
        };
        each(u32::from(p) << 16 | u32::from(after));
    }
}

/// The letters that a Hangul syllable is made of.
fn jamo(c: u32, mut each: impl FnMut(u32)) {
    let index = c - HANGUL_FIRST;
    each(0x1100 + index / 588);
    each(0x1161 + index % 588 / 28);
    if !index.is_multiple_of(28) {
        each(0x11A7 + index % 28);
    }
}

/// The weights of `utf8mb4_general_ci`, one for each character: mostly its capital letter without
/// accents.
#[derive(Debug)]
pub(super) struct General {
    pages: Vec<Option<Box<[u16; 256]>>>,
}

pub(super) fn general() -> &'static General {
    static TABLE: OnceLock<General> = OnceLock::new();
    TABLE.get_or_init(|| General::parse(include_str!("weights_general.txt")))
}

impl General {
    fn parse(text: &str) -> Self {
        let mut pages: Vec<Option<Box<[u16; 256]>>> = vec![None; 256];
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let (chars, what) = line.split_once(' ').expect("a range and a weight");
            for c in range(chars) {
                let page = pages[c as usize >> 8].get_or_insert_with(|| {
                    let first = c & 0xFF00;
                    Box::new(std::array::from_fn(|i| (first as usize + i) as u16))
                });
                let number = hex(&what[1..]);
                page[(c & 0xFF) as usize] = match what.as_bytes()[0] {
                    b'+' => c + number,
                    b'-' => c - number,
                    _ => number,
                } as u16;
            }
        }
        Self { pages }
    }

    #[inline]
    pub(super) fn weight(&self, c: char) -> u16 {
        let c = u32::from(c);
        match self.pages.get(c as usize >> 8) {
            Some(Some(page)) => page[(c & 0xFF) as usize],
            Some(None) => c as u16,
            None => REPLACEMENT,
        }
    }

    /// Appends the weight in the form of UTF-8, so that ASCII characters have one byte.
    #[inline]
    pub(super) fn push(weight: u16, out: &mut Vec<u8>) {
        match weight {
            0..0x80 => out.push(weight as u8),
            0x80..0x800 => {
                out.extend_from_slice(&[0xC0 | (weight >> 6) as u8, 0x80 | (weight & 0x3F) as u8]);
            }
            _ => out.extend_from_slice(&[
                0xE0 | (weight >> 12) as u8,
                0x80 | (weight >> 6 & 0x3F) as u8,
                0x80 | (weight & 0x3F) as u8,
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chars() -> impl Iterator<Item = char> {
        (0..=0x10_FFFF).filter_map(char::from_u32)
    }

    /// The check sum that `generate.cjs` made of the answers of MySQL.
    fn checksum(mut weights: impl FnMut(char, &mut Vec<u16>)) -> String {
        let mut sum = 0xCBF2_9CE4_8422_2325_u64;
        let mut add = |n: u32| sum = (sum ^ u64::from(n)).wrapping_mul(0x100_0000_01B3);
        let mut buffer = Vec::new();
        for c in chars() {
            buffer.clear();
            weights(c, &mut buffer);
            buffer.iter().for_each(|&w| add(w.into()));
            add(0x1_FFFF);
        }
        format!("# {sum:016x}")
    }

    #[test]
    fn every_character_has_the_weights_of_mysql() {
        let first = |text: &'static str| text.lines().next().unwrap();
        let of = |table: &'static Uca, levels| {
            checksum(|c, out| table.weight_string(c.encode_utf8(&mut [0; 4]), levels, out))
        };
        assert_eq!(of(uca_0900(), 3), first(include_str!("weights_0900.txt")));
        assert_eq!(
            of(uca_unicode(), 1),
            first(include_str!("weights_unicode.txt"))
        );
        assert_eq!(
            checksum(|c, out| out.push(general().weight(c))),
            first(include_str!("weights_general.txt"))
        );
    }

    #[test]
    fn key_bytes_are_in_the_order_of_the_weights() {
        for table in [uca_0900(), uca_unicode()] {
            let mut weights = Vec::new();
            for c in chars() {
                table.primaries(c, &mut |weight| weights.push(weight));
            }
            weights.sort_unstable();
            weights.dedup();
            let keys: Vec<Vec<u8>> = weights
                .iter()
                .map(|&weight| {
                    let mut key = Vec::new();
                    table.push(weight, &mut key);
                    key
                })
                .collect();
            for pair in keys.windows(2) {
                assert!(pair[0] < pair[1] && !pair[1].starts_with(&pair[0]));
                assert!(pair[0][0] >= 2);
            }
        }
    }

    #[test]
    fn keys_of_syllables_are_in_the_order_of_the_weights() {
        let table = uca_0900();
        let others = "\0 aZ\u{301}ßʒאあカ一㐀\u{10FFFF}\u{17000}\u{FFFD}\u{1112}\u{1113}\u{1161}\u{1175}\u{1176}\u{11A8}\u{11C2}\u{11C3}";
        let texts: Vec<String> = [
            "가",
            "각",
            "갛",
            "힣",
            "\u{1100}",
            "\u{1112}\u{1175}",
            "\u{1161}",
        ]
        .iter()
        .flat_map(|syllable| {
            let with = move |c: char| [format!("{syllable}{c}"), format!("{syllable}{c}가")];
            std::iter::once((*syllable).to_owned()).chain(others.chars().flat_map(with))
        })
        .collect();
        let of = |text: &String| {
            let (mut weights, mut key) = (Vec::new(), Vec::new());
            for c in text.chars() {
                table.primaries(c, &mut |weight| weights.push(weight));
            }
            table.push_text(text, &mut key);
            (weights, key)
        };
        for a in &texts {
            if a.chars().all(|c| ('가'..='힣').contains(&c)) {
                assert!(of(a).1.len() <= a.chars().count() * 4, "{a:?}");
            }
            for b in &texts {
                let ((x, x_key), (y, y_key)) = (of(a), of(b));
                assert_eq!(x.cmp(&y), x_key.cmp(&y_key), "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn runs_of_lowest_weights_keep_the_order() {
        let mut levels: Vec<Vec<u8>> = Vec::new();
        for first in [0, 1, 2, 127, 128, 129, 256, 300] {
            for higher in [1, 0x7D, 0x7E, 0xF4] {
                for second in [0, 1, 128, 200] {
                    let mut level = vec![0; first];
                    level.push(higher);
                    levels.push(level.clone());
                    level.resize(level.len() + second, 0);
                    level.push(1);
                    levels.push(level);
                }
            }
        }
        let key = |weights: &[u8]| {
            let (mut level, mut out) = (Level::default(), Vec::new());
            weights.iter().for_each(|&w| level.push(w, &mut out));
            assert!(!out.contains(&END));
            out
        };
        for a in &levels {
            for b in &levels {
                assert_eq!(a.cmp(b), key(a).cmp(&key(b)), "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn the_lowest_accent_weights_belong_to_the_first_level() {
        let table = uca_0900();
        for c in chars() {
            let mut first = 0;
            table.primaries(c, &mut |_| first += 1);
            let mut lowest = 0;
            table.accents(c, &mut |s, t| {
                lowest += usize::from(s == SECONDARY);
                assert!(t >= TERTIARY && s - SECONDARY < 0xFF, "{c:?}");
            });
            assert_eq!(first, lowest, "{c:?}");
        }
    }
}
