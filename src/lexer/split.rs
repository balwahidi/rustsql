//! Cuts a text of several statements at the `;` between them, without parsing it.

use std::ops::Range;

use super::{MYSQL_EXEC_COMMENT_VERSION, parse_exec_comment_version};
use crate::session::SessionConfig;

/// How the `sql_mode` reads quotes and backslashes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuoteRules {
    pub no_backslash_escapes: bool,
    /// `"..."` is a quoted name, not a string.
    pub ansi_quotes: bool,
}

impl From<bool> for QuoteRules {
    fn from(no_backslash_escapes: bool) -> Self {
        Self {
            no_backslash_escapes,
            ansi_quotes: false,
        }
    }
}

impl From<&SessionConfig> for QuoteRules {
    fn from(config: &SessionConfig) -> Self {
        Self {
            no_backslash_escapes: config.no_backslash_escapes,
            ansi_quotes: config.ansi_quotes,
        }
    }
}

/// Zero-allocation incremental SQL statement scanner sharing exact quote/comment rules with
/// [`split_statements`].
///
/// Returns `Some((stmt, remaining))` for the next `;`-terminated segment (or final non-empty
/// trailing segment before EOF), or `None` when `remaining` contains only whitespace and regular
/// comments with no `;`.
///
/// When a bare empty `;` (or whitespace/comment-only segment followed by `;`) is encountered,
/// returns `Some(("", remaining))` so callers such as `COM_QUERY` multi-statement execution can
/// reject `"SELECT 1;; SELECT 2"` with `1065 Query was empty` while ignoring a single trailing `;`
/// and preserving standalone `""` / `"/* comment */"` behavior.
pub fn take_next_statement(remaining: &str, quotes: impl Into<QuoteRules>) -> Option<(&str, &str)> {
    take_next_statement_inner(remaining, quotes.into(), false)
}

/// Variant of [`take_next_statement`] used by `COM_QUERY` execution so semicolon-terminated
/// comment-only segments (e.g. `/* comment */;` or `SELECT 1; /* comment */;`) are returned to
/// the parser (producing `OK` via `Statement::EmptyComment`), while bare `;`, `;;`, and `; SELECT 1`
/// still return `""` (`1065 Query was empty`).
pub fn take_next_statement_for_exec(
    remaining: &str,
    quotes: impl Into<QuoteRules>,
) -> Option<(&str, &str)> {
    take_next_statement_inner(remaining, quotes.into(), true)
}

/// Splits a multi-statement SQL script into individual statement slices.
///
/// Semicolons inside strings, quoted identifiers, `--` line comments, `#` line comments, and
/// `/* ... */` block comments never split a statement, nor do those inside the body of a trigger.
/// Empty statements containing only whitespace and regular comments are omitted; malformed
/// slices (such as unclosed strings/comments or executable comments) are preserved so the
/// parser can report structured diagnostics.
pub fn split_statements(script: &str, quotes: impl Into<QuoteRules>) -> Vec<&str> {
    let quotes = quotes.into();
    let mut out = Vec::new();
    let mut remaining = script;
    while let Some((stmt, rest)) = take_next_statement(remaining, quotes) {
        if !stmt.is_empty() {
            out.push(stmt);
        }
        remaining = rest;
    }
    out
}

/// Where the strings and quoted names of `text` are, in order.
pub(crate) fn quoted_parts(text: &str, quotes: QuoteRules) -> Vec<Range<usize>> {
    let mut scan = Scanner::new(text, quotes);
    let mut parts = Vec::new();
    while let Some(piece) = scan.next_piece() {
        if piece == Piece::Quoted {
            parts.push(scan.piece_start..scan.pos);
        }
    }
    parts
}

fn take_next_statement_inner(
    remaining: &str,
    quotes: QuoteRules,
    preserve_comment_only: bool,
) -> Option<(&str, &str)> {
    let mut scan = Scanner::new(remaining, quotes);
    let mut body = Body::default();
    match scan.after_trigger_header() {
        Some(at_body) => scan = at_body,
        None => body.is_plain = true,
    }
    while let Some(piece) = scan.next_piece() {
        if !body.ends_at(piece, &mut scan) {
            continue;
        }
        let end = scan.pos - 1;
        let stmt = if scan.has_content || (preserve_comment_only && scan.saw_comment) {
            remaining[..end].trim()
        } else {
            ""
        };
        return Some((stmt, &remaining[end + 1..]));
    }
    let tail = remaining.trim();
    (scan.has_content && !tail.is_empty()).then_some((tail, ""))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    Begin,
    If,
    /// The statement `CASE ... END CASE`.
    Case,
    /// The expression `CASE ... END`.
    CaseExpr,
}

/// What of the body of a trigger is still open.
#[derive(Default)]
struct Body {
    /// Not a trigger: the next `;` ends the statement.
    is_plain: bool,
    blocks: Vec<Block>,
    in_statement: bool,
    /// The word after a `.` or `@` is a name.
    is_name_next: bool,
}

impl Body {
    /// Whether `piece`, which `scan` has just read, is the `;` that ends the whole statement.
    fn ends_at(&mut self, piece: Piece<'_>, scan: &mut Scanner<'_>) -> bool {
        let is_end = piece == Piece::Symbol(b';') && !scan.in_exec_comment;
        if self.is_plain {
            return is_end;
        }
        if is_end && self.blocks.is_empty() {
            return true;
        }
        let is_name = std::mem::replace(
            &mut self.is_name_next,
            matches!(piece, Piece::Symbol(b'.' | b'@')),
        );
        let is_first = !std::mem::replace(&mut self.in_statement, true);
        match piece {
            Piece::Symbol(b';') => self.in_statement = false,
            // A label.
            Piece::Symbol(b':') if scan.bytes.get(scan.pos) != Some(&b'=') => {
                self.in_statement = false;
            }
            Piece::Word(word) if !is_name => self.read_word(word, is_first, scan),
            _ => {}
        }
        false
    }

    /// `is_first`: a statement can start with this word.
    fn read_word(&mut self, word: &[u8], is_first: bool, scan: &mut Scanner<'_>) {
        let is = |keyword: &str| word.eq_ignore_ascii_case(keyword.as_bytes());
        let top = self.blocks.last().copied();
        if is("END") {
            if top == Some(Block::CaseExpr) {
                self.blocks.pop();
            } else if scan.next_is("IF") {
                self.close(Block::If, scan);
            } else if scan.next_is("CASE") {
                self.close(Block::Case, scan);
            } else if ["WHILE", "LOOP", "REPEAT"].iter().any(|k| scan.next_is(k)) {
                scan.next_piece();
            } else if is_first && let Some(at) = self.last(Block::Begin) {
                self.blocks.truncate(at);
            }
        } else if is("CASE") {
            self.blocks.push(if is_first {
                Block::Case
            } else {
                Block::CaseExpr
            });
        } else if is("IF") && is_first {
            self.blocks.push(Block::If);
        } else if is("BEGIN") && is_first {
            let starts_transaction = scan.clone().next_piece() == Some(Piece::Symbol(b';'))
                || scan.next_is("WORK")
                || scan.next_is("TRANSACTION");
            if !starts_transaction {
                self.blocks.push(Block::Begin);
                self.in_statement = false;
            }
        } else if is("DECLARE") && is_first {
            // The statement of a handler starts after its conditions.
            self.in_statement = !scan.skip_handler_conditions();
        } else if is("THEN") || is("ELSE") {
            self.in_statement = !matches!(top, Some(Block::If | Block::Case));
        } else if is("LOOP") {
            self.in_statement = false;
        } else if is("DO") || is("REPEAT") {
            // `DO` alone is a statement, and `REPEAT(...)` a function.
            self.in_statement = is_first == is("DO");
        }
    }

    fn last(&self, block: Block) -> Option<usize> {
        self.blocks.iter().rposition(|&open| open == block)
    }

    /// Reads the word after `END` and closes the last `block`.
    fn close(&mut self, block: Block, scan: &mut Scanner<'_>) {
        scan.next_piece();
        if let Some(at) = self.last(block) {
            self.blocks.truncate(at);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece<'a> {
    /// A keyword, a name or a number.
    Word(&'a [u8]),
    /// A string or a quoted name.
    Quoted,
    Symbol(u8),
}

/// Reads a text piece by piece, without blanks and comments. The inside of an executable comment
/// belongs to the text.
#[derive(Clone)]
struct Scanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    /// Of the last piece.
    piece_start: usize,
    quotes: QuoteRules,
    in_exec_comment: bool,
    has_content: bool,
    saw_comment: bool,
}

const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80
}

impl<'a> Scanner<'a> {
    fn new(text: &'a str, quotes: QuoteRules) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            piece_start: 0,
            quotes,
            in_exec_comment: false,
            has_content: false,
            saw_comment: false,
        }
    }

    fn next_piece(&mut self) -> Option<Piece<'a>> {
        self.skip_blanks();
        let b = *self.bytes.get(self.pos)?;
        if b == b';' {
            self.pos += 1;
            return Some(Piece::Symbol(b));
        }
        self.has_content = true;
        self.piece_start = self.pos;
        if matches!(b, b'\'' | b'"' | b'`') {
            self.skip_quoted(b);
            return Some(Piece::Quoted);
        }
        let start = self.pos;
        if !is_word_byte(b) {
            self.pos += 1;
            return Some(Piece::Symbol(b));
        }
        self.skip_while(is_word_byte);
        // The dot of `1.` does not make the next word a name.
        if self.bytes[start..self.pos].iter().all(u8::is_ascii_digit)
            && self.bytes.get(self.pos) == Some(&b'.')
        {
            self.pos += 1;
            self.skip_while(is_word_byte);
        }
        Some(Piece::Word(&self.bytes[start..self.pos]))
    }

    fn next_is(&self, keyword: &str) -> bool {
        self.clone().take_word(keyword)
    }

    /// Reads the next piece, which should be `keyword`.
    fn take_word(&mut self, keyword: &str) -> bool {
        matches!(self.next_piece(), Some(Piece::Word(word))
            if word.eq_ignore_ascii_case(keyword.as_bytes()))
    }

    /// Reads the rest of `DECLARE ... HANDLER FOR condition, ...`, if there is one.
    fn skip_handler_conditions(&mut self) -> bool {
        let mut ahead = self.clone();
        let Some(Piece::Word(_)) = ahead.next_piece() else {
            return false;
        };
        if !(ahead.take_word("HANDLER") && ahead.take_word("FOR")) {
            return false;
        }
        loop {
            if ahead.next_is("SQLSTATE") {
                ahead.next_piece();
                if ahead.next_is("VALUE") {
                    ahead.next_piece();
                }
            } else if ahead.next_is("NOT") {
                ahead.next_piece();
            }
            ahead.next_piece();
            *self = ahead.clone();
            if ahead.next_piece() != Some(Piece::Symbol(b',')) {
                return true;
            }
        }
    }

    fn skip_while(&mut self, is_part: impl Fn(u8) -> bool) {
        while self.bytes.get(self.pos).is_some_and(|&b| is_part(b)) {
            self.pos += 1;
        }
    }

    fn skip_blanks(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            let next = self.bytes.get(self.pos + 1);
            match b {
                _ if b.is_ascii_whitespace() => self.pos += 1,
                b'#' => self.skip_line(),
                b'-' if next == Some(&b'-')
                    && self.bytes.get(self.pos + 2).is_none_or(|&n| n <= 0x20) =>
                {
                    self.skip_line();
                }
                b'*' if self.in_exec_comment && next == Some(&b'/') => {
                    self.in_exec_comment = false;
                    self.pos += 2;
                }
                b'/' if next == Some(&b'*') => self.skip_comment(),
                _ => break,
            }
        }
    }

    fn skip_line(&mut self) {
        self.saw_comment = true;
        self.skip_while(|b| b != b'\n');
    }

    /// Skips a comment, or only the start of one that is executed.
    fn skip_comment(&mut self) {
        self.saw_comment = true;
        let inside = &self.bytes[self.pos + 2..];
        if inside.first() == Some(&b'!') {
            let version = parse_exec_comment_version(self.bytes, self.pos + 3);
            if version.is_none_or(|(version, _)| version <= MYSQL_EXEC_COMMENT_VERSION) {
                self.has_content = true;
                self.in_exec_comment = true;
                self.pos += 3 + version.map_or(0, |(_, digits)| digits);
                return;
            }
        }
        // The parser reports a comment of MariaDB, and one without an end.
        self.has_content |= matches!(inside, [b'M' | b'm', b'!', ..]);
        match inside.windows(2).position(|pair| pair == b"*/") {
            Some(len) => self.pos += len + 4,
            None => {
                self.has_content = true;
                self.pos = self.bytes.len();
            }
        }
    }

    fn skip_quoted(&mut self, quote: u8) {
        let escapes = !self.quotes.no_backslash_escapes
            && (quote == b'\'' || (quote == b'"' && !self.quotes.ansi_quotes));
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'\\' && escapes {
                let escaped = self.text[self.pos..].chars().next();
                self.pos += escaped.map_or(0, char::len_utf8);
            } else if b == quote {
                if self.bytes.get(self.pos) != Some(&quote) {
                    break;
                }
                self.pos += 1;
            }
        }
    }

    /// The scanner at the body, if the text starts with the header of a `CREATE TRIGGER`.
    fn after_trigger_header(&self) -> Option<Self> {
        let mut scan = self.clone();
        if !scan.take_word("CREATE") {
            return None;
        }
        if scan.next_is("DEFINER") {
            scan.next_piece();
            scan.skip_account()?;
        }
        if !scan.take_word("TRIGGER") {
            return None;
        }
        let mut is_name = false;
        loop {
            match scan.next_piece()? {
                Piece::Word(word) if !is_name && word.eq_ignore_ascii_case(b"FOR") => break,
                Piece::Symbol(b';') if !scan.in_exec_comment => return None,
                piece => is_name = piece == Piece::Symbol(b'.'),
            }
        }
        if !scan.take_word("EACH") || !scan.take_word("ROW") {
            return None;
        }
        if scan.next_is("FOLLOWS") || scan.next_is("PRECEDES") {
            scan.next_piece();
            scan.next_piece();
        }
        Some(scan)
    }

    /// Skips `= user@host` or `= CURRENT_USER()`. The host can be a name with dots or an address.
    fn skip_account(&mut self) -> Option<()> {
        if self.next_piece()? != Piece::Symbol(b'=') {
            return None;
        }
        let user = self.next_piece()?;
        let mut rest = self.clone();
        match rest.next_piece()? {
            Piece::Symbol(b'@') => {
                rest.skip_blanks();
                match rest.bytes.get(rest.pos)? {
                    b'\'' | b'"' | b'`' => {
                        rest.next_piece();
                    }
                    _ => rest
                        .skip_while(|b| is_word_byte(b) || matches!(b, b'%' | b'-' | b':' | b'.')),
                }
                *self = rest;
            }
            Piece::Symbol(b'(') if matches!(user, Piece::Word(_)) => {
                rest.next_piece();
                *self = rest;
            }
            _ => {}
        }
        Some(())
    }
}
