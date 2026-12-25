//! The digest of a statement as `STATEMENT_DIGEST` and `STATEMENT_DIGEST_TEXT` give it. MySQL makes it
//! from the tokens of its parser with the literals left out, so this module has the numbers of these
//! tokens, and the same statement has the same digest on both servers.

use std::collections::HashMap;
use std::sync::OnceLock;

use sha2::{Digest as _, Sha256};

use crate::lexer::{Token, TokenKind};

/// More tokens are left out, as with MySQL's default for `max_digest_length`.
const MAX_BYTES: usize = 1024;

/// `lex_token_array` of MySQL 8.4.10: a name, how it is read, its number, and the name that stands for
/// all with this number. `(` marks a function, which has a parenthesis right behind its name, `+` a
/// word that can have hints behind it, and `*` a word of these hints.
const KEYWORDS: &str = include_str!("statement_digest/keywords.txt");

const NOT: u16 = 622;
const NULL: u16 = 627;
const IN: u16 = 504;
const WITH: u16 = 892;
const WITH_ROLLUP: u16 = 894;
const CHARSET: u16 = 852;
const VALUE: u16 = 1100;
const VALUE_LIST: u16 = 1101;
const ROW_OF_ONE: u16 = 1102;
const ROWS_OF_ONE: u16 = 1103;
const ROW: u16 = 1104;
const ROWS: u16 = 1105;
const IDENT: u16 = 1106;
/// The name of a table in a hint, with that of its query block behind it.
const IDENT_AT: u16 = 1107;
const HINTS_START: u16 = 1108;
const HINTS_END: u16 = 1109;
const IN_ROW: u16 = 1110;

/// Tokens that are neither words nor single characters.
const OPERATORS: &[(u16, &str)] = &[
    (415, "="),
    (416, "<=>"),
    (549, "<"),
    (522, "<="),
    (469, ">"),
    (456, ">="),
    (614, "!="),
    (759, "<<"),
    (760, ">>"),
    (273, "&&"),
    (642, "||"),
    (644, "||"),
    (757, ":="),
    (514, "->"),
    (907, "->>"),
    (WITH_ROLLUP, "WITH ROLLUP"),
    (CHARSET, "(_charset)"),
    (VALUE, "?"),
    (VALUE_LIST, "?, ..."),
    (ROW_OF_ONE, "(?)"),
    (ROWS_OF_ONE, "(?) /* , ... */"),
    (ROW, "(...)"),
    (ROWS, "(...) /* , ... */"),
    (HINTS_START, "/*+"),
    (HINTS_END, "*/"),
    (IN_ROW, "IN (...)"),
];

const CHARSETS: &[&str] = &[
    "armscii8", "ascii", "big5", "binary", "cp1250", "cp1251", "cp1256", "cp1257", "cp850",
    "cp852", "cp866", "cp932", "dec8", "eucjpms", "euckr", "gb18030", "gb2312", "gbk", "geostd8",
    "greek", "hebrew", "hp8", "keybcs2", "koi8r", "koi8u", "latin1", "latin2", "latin5", "latin7",
    "macce", "macroman", "sjis", "swe7", "tis620", "ucs2", "ujis", "utf16", "utf16le", "utf32",
    "utf8mb3", "utf8mb4", "utf8",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Word,
    Function,
    /// Hints can follow.
    Hintable,
    Hint,
}

struct Tables {
    words: HashMap<&'static str, (u16, Kind)>,
    hints: HashMap<&'static str, u16>,
    names: HashMap<u16, &'static str>,
    /// Behind these an operand begins, so a sign before a number belongs to it.
    before_sign: Vec<u16>,
    /// Behind these `NULL` is a value.
    before_null: Vec<u16>,
}

impl Tables {
    fn get() -> &'static Self {
        static TABLES: OnceLock<Tables> = OnceLock::new();
        TABLES.get_or_init(Self::read)
    }

    fn read() -> Self {
        let mut tables = Self {
            words: HashMap::new(),
            hints: HashMap::new(),
            names: OPERATORS.iter().copied().collect(),
            before_sign: Vec::new(),
            before_null: Vec::new(),
        };
        for line in KEYWORDS.lines() {
            let mut parts = line.splitn(3, ' ');
            let (Some(name), Some(number)) = (parts.next(), parts.next()) else {
                continue;
            };
            let number: u16 = number.parse().expect("the table has numbers");
            let word = name.trim_end_matches(['(', '+', '*']);
            let kind = match name.as_bytes()[name.len() - 1] {
                b'(' => Kind::Function,
                b'+' => Kind::Hintable,
                b'*' => Kind::Hint,
                _ => Kind::Word,
            };
            if kind == Kind::Hint {
                tables.hints.insert(word, number);
            } else {
                tables.words.insert(word, (number, kind));
            }
            tables.names.insert(number, parts.next().unwrap_or(word));
        }
        let numbers = |words: &str| -> Vec<u16> {
            words
                .split_whitespace()
                .map(|word| match tables.words.get(word) {
                    Some((number, _)) => *number,
                    None => (OPERATORS.iter().find(|(_, name)| *name == word))
                        .map_or_else(|| u16::from(word.as_bytes()[0]), |(number, _)| *number),
                })
                .collect()
        };
        let before_sign = numbers(
            "% & ( * + , - / ^ | && AND AT BETWEEN CASE DEFAULT DIV ELSEIF ENDS EVERY IF INTERVAL \
             LIKE MOD NOT || OR RLIKE RETURN SELECT << >> STARTS UNTIL WHEN WHILE XOR",
        );
        let mut before_null = before_sign.clone();
        before_null.extend(numbers(
            "= < > <= >= != <=> := ~ ! ALL ANY BOTH BY DISTINCT DO ELSE ESCAPE EXPLAIN FOR FROM \
             HAVING HIGH_PRIORITY IN LEADING OFFSET ON SQL_BIG_RESULT SQL_BUFFER_RESULT \
             SQL_CALC_FOUND_ROWS SQL_NO_CACHE SQL_SMALL_RESULT STRAIGHT_JOIN THEN TRAILING USING \
             WHERE",
        ));
        before_null.extend([644, HINTS_END]);
        tables.before_sign = before_sign;
        tables.before_null = before_null;
        tables
    }

    fn word(&self, word: &str, is_call: bool) -> Option<(u16, Kind)> {
        let found = self.words.get(word.to_ascii_uppercase().as_str())?;
        (found.1 != Kind::Function || is_call).then_some(*found)
    }
}

/// What a digest is made of: two bytes for each token, and for an identifier its length and its text.
#[derive(Default)]
pub(crate) struct StatementDigest {
    bytes: Vec<u8>,
    is_full: bool,
    /// Tokens before the end of the last identifier are never joined.
    after_ident: usize,
    /// The tokens before [`NULL`] as they were written.
    last: Vec<u16>,
}

/// The modes of a session that change how a statement is read.
#[derive(Clone, Copy, Default)]
pub(crate) struct Modes {
    pub pipes_as_concat: bool,
    pub ignore_space: bool,
}

impl StatementDigest {
    /// The digest of the statement `source` with these tokens.
    pub(crate) fn of(source: &str, tokens: &[Token<'_>], modes: Modes) -> Self {
        let mut digest = Self::default();
        let tables = Tables::get();
        let text = source.as_bytes();
        let byte = |at: usize| text.get(at).copied().unwrap_or(b' ');
        let mut done = 0;
        for (i, token) in tokens.iter().enumerate() {
            let (start, end) = (token.span.start, token.span.end);
            if start < done {
                continue;
            }
            done = end;
            let previous = i.checked_sub(1).map(|i| &tokens[i]);
            let touches = previous.is_some_and(|token| token.span.end == start);
            let is_behind =
                |kind: &TokenKind<'_>| touches && previous.is_some_and(|token| token.kind == *kind);
            let one = match &token.kind {
                TokenKind::Eof => break,
                TokenKind::Word(word) => {
                    let is_variable = is_behind(&TokenKind::AtAt);
                    let is_name = is_behind(&TokenKind::Dot)
                        || !is_variable && byte(end) == b'.' && is_ident_byte(byte(end + 1));
                    if is_name {
                        digest.ident(IDENT, word);
                        continue;
                    }
                    if word.eq_ignore_ascii_case("n") && byte(end) == b'\'' {
                        // The string follows.
                        continue;
                    }
                    if let Some(name) = word.strip_prefix('_')
                        && CHARSETS.iter().any(|set| set.eq_ignore_ascii_case(name))
                    {
                        digest.token(CHARSET);
                        continue;
                    }
                    let mut next = end;
                    while modes.ignore_space
                        && byte(next).is_ascii_whitespace()
                        && next < text.len()
                    {
                        next += 1;
                    }
                    match tables.word(word, !is_variable && byte(next) == b'(') {
                        None => digest.ident(IDENT, word),
                        Some((WITH, _))
                            if let Some(next) = tokens.get(i + 1)
                                && let TokenKind::Word(word) = next.kind
                                && word.eq_ignore_ascii_case("ROLLUP") =>
                        {
                            digest.token(WITH_ROLLUP);
                            done = next.span.end;
                        }
                        Some((NULL, _)) if digest.is_value_next(tables) => {
                            digest.value();
                            digest.last.push(NULL);
                        }
                        Some((number, kind)) => {
                            digest.token(number);
                            if kind == Kind::Hintable {
                                digest.hints(source, end, tables);
                            }
                        }
                    }
                    continue;
                }
                TokenKind::QuotedIdent(name) => {
                    digest.ident(IDENT, name);
                    continue;
                }
                TokenKind::IntLit(_)
                | TokenKind::DecLit(_)
                | TokenKind::HexLit(_)
                | TokenKind::BitLit(_) => {
                    digest.number(tables);
                    continue;
                }
                TokenKind::StrLit(_) | TokenKind::Question => {
                    digest.value();
                    continue;
                }
                TokenKind::RParen => {
                    digest.close();
                    continue;
                }
                TokenKind::At => {
                    digest.token(b'@'.into());
                    if !matches!(byte(end), b'\'' | b'"' | b'`') {
                        while done < text.len() && (is_ident_byte(text[done]) || text[done] == b'.')
                        {
                            done += 1;
                        }
                        digest.value();
                    }
                    continue;
                }
                TokenKind::AtAt => {
                    digest.token(b'@'.into());
                    b'@'.into()
                }
                TokenKind::LParen => b'('.into(),
                TokenKind::Comma => b','.into(),
                TokenKind::Semicolon => b';'.into(),
                TokenKind::Plus => b'+'.into(),
                TokenKind::Minus => b'-'.into(),
                TokenKind::Star => b'*'.into(),
                TokenKind::Slash => b'/'.into(),
                TokenKind::Percent => b'%'.into(),
                TokenKind::Amp => b'&'.into(),
                TokenKind::Pipe => b'|'.into(),
                TokenKind::Caret => b'^'.into(),
                TokenKind::Tilde => b'~'.into(),
                TokenKind::LBrace => b'{'.into(),
                TokenKind::RBrace => b'}'.into(),
                TokenKind::Bang => b'!'.into(),
                TokenKind::Dot => b'.'.into(),
                TokenKind::Eq => 415,
                TokenKind::NullSafeEq => 416,
                TokenKind::Neq => 614,
                TokenKind::Lt => 549,
                TokenKind::LtEq => 522,
                TokenKind::Gt => 469,
                TokenKind::GtEq => 456,
                TokenKind::Arrow => 514,
                TokenKind::ArrowGt => 907,
                TokenKind::AndAnd => 273,
                TokenKind::PipePipe if modes.pipes_as_concat => 644,
                TokenKind::PipePipe => 642,
                TokenKind::Shl => 759,
                TokenKind::Shr => 760,
                TokenKind::ColonEq => 757,
            };
            digest.token(one);
        }
        digest
    }

    /// The hints in the comment `/*+ ... */` behind a word that ends at `start`.
    fn hints(&mut self, source: &str, start: usize, tables: &Tables) {
        let Some(hints) = source[start..].trim_start().strip_prefix("/*+") else {
            return;
        };
        let Some((mut rest, _)) = hints.split_once("*/") else {
            return;
        };
        self.token(HINTS_START);
        loop {
            rest = rest.trim_start();
            let Some(first) = rest.bytes().next() else {
                break;
            };
            let len = rest.bytes().take_while(|&b| is_ident_byte(b)).count();
            if len > 0 {
                let (word, behind) = rest.split_at(len);
                rest = behind;
                if word.bytes().all(|b| b.is_ascii_digit()) {
                    self.value();
                } else if rest.starts_with('@') {
                    self.ident(IDENT_AT, word);
                } else {
                    match tables.hints.get(word.to_ascii_uppercase().as_str()) {
                        Some(number) => self.token(*number),
                        None => self.ident(IDENT, word),
                    }
                }
                continue;
            }
            rest = &rest[rest.chars().next().map_or(1, char::len_utf8)..];
            match first {
                b'`' | b'"' => {
                    let (name, behind) = rest.split_once(char::from(first)).unwrap_or((rest, ""));
                    rest = behind;
                    let kind = if rest.starts_with('@') {
                        IDENT_AT
                    } else {
                        IDENT
                    };
                    self.ident(kind, name);
                }
                b'\'' => {
                    rest = rest.split_once('\'').map_or("", |(_, behind)| behind);
                    self.value();
                }
                b')' => self.close(),
                b'=' => self.token(415),
                other => self.token(other.into()),
            }
        }
        self.token(HINTS_END);
    }

    fn token(&mut self, token: u16) {
        self.last.push(token);
        self.store(token, None);
    }

    fn ident(&mut self, kind: u16, name: &str) {
        self.last.push(kind);
        self.store(kind, Some(name));
        self.after_ident = self.bytes.len();
    }

    fn store(&mut self, token: u16, name: Option<&str>) {
        let len = 2 + name.map_or(0, |name| 2 + name.len());
        self.is_full |= self.bytes.len() + len > MAX_BYTES;
        if self.is_full {
            return;
        }
        self.bytes.extend_from_slice(&token.to_le_bytes());
        if let Some(name) = name {
            self.bytes
                .extend_from_slice(&(name.len() as u16).to_le_bytes());
            self.bytes.extend_from_slice(name.as_bytes());
        }
    }

    /// The token at this place from the end, which is 1 for the last one.
    fn peek(&self, from_end: usize) -> Option<u16> {
        let at = self.bytes.len().checked_sub(2 * from_end)?;
        (at >= self.after_ident).then(|| u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]]))
    }

    fn drop_last(&mut self, tokens: usize) {
        self.bytes.truncate(self.bytes.len() - 2 * tokens);
    }

    fn number(&mut self, tables: &Tables) {
        while !self.is_full
            && matches!(self.peek(1), Some(sign) if sign == u16::from(b'-') || sign == u16::from(b'+'))
            && (self.peek(2)).is_some_and(|before| tables.before_sign.contains(&before))
        {
            self.drop_last(1);
        }
        self.value();
    }

    fn value(&mut self) {
        self.last.push(VALUE);
        if self.is_full {
            return;
        }
        if self.peek(1) == Some(b','.into()) && matches!(self.peek(2), Some(VALUE | VALUE_LIST)) {
            self.drop_last(2);
            self.store(VALUE_LIST, None);
        } else {
            self.store(VALUE, None);
        }
    }

    /// `)`, which can end a row of values.
    fn close(&mut self) {
        self.last.push(b')'.into());
        if self.is_full {
            return;
        }
        let (row, rows) = match self.peek(1) {
            Some(VALUE) => (ROW_OF_ONE, ROWS_OF_ONE),
            Some(VALUE_LIST) => (ROW, ROWS),
            _ => return self.store(b')'.into(), None),
        };
        if self.peek(2) != Some(b'('.into()) {
            return self.store(b')'.into(), None);
        }
        self.drop_last(2);
        if self.peek(1) == Some(IN) {
            self.drop_last(1);
            self.store(IN_ROW, None);
        } else if self.peek(1) == Some(b','.into())
            && (self.peek(2)).is_some_and(|before| before == row || before == rows)
        {
            self.drop_last(2);
            self.store(rows, None);
        } else {
            self.store(row, None);
        }
    }

    /// Whether `NULL` is a value here, and no attribute of a column or part of `IS NULL`.
    fn is_value_next(&self, tables: &Tables) -> bool {
        let mut before = self.last.as_slice();
        if let [rest @ .., NOT] = before {
            before = rest;
        }
        match before.last() {
            None => false,
            Some(last) => tables.before_null.contains(last),
        }
    }

    pub(crate) fn hash(&self) -> String {
        let hash = Sha256::digest(&self.bytes);
        hash.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(crate) fn text(&self) -> String {
        let names = &Tables::get().names;
        let mut out = String::new();
        let mut rest = self.bytes.as_slice();
        while let Some((token, behind)) = rest.split_first_chunk() {
            rest = behind;
            let token = u16::from_le_bytes(*token);
            if token == IDENT || token == IDENT_AT {
                let Some((len, behind)) = rest.split_first_chunk() else {
                    break;
                };
                let (name, behind) = behind.split_at(u16::from_le_bytes(*len).into());
                rest = behind;
                out.push('`');
                out.push_str(&String::from_utf8_lossy(name));
                out.push('`');
                if token == IDENT {
                    out.push(' ');
                }
            } else if token == u16::from(b'@') {
                out.push('@');
            } else {
                match names.get(&token) {
                    Some(name) => out.push_str(name),
                    None => out.push(char::from(token as u8)),
                }
                out.push(' ');
            }
        }
        out.truncate(out.trim_end_matches(' ').len());
        out
    }
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | 0x80..)
}
