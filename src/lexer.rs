use std::borrow::Cow;

use crate::error::{Span, SqlError};

/// Token kinds emitted by the streaming SQL lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind<'a> {
    Word(&'a str),
    QuotedIdent(Cow<'a, str>),
    /// An integer literal that fits in `u64`.
    IntLit(u128),
    /// Any other number: with a fraction, too large for `u64`, or with an exponent (a `DOUBLE`,
    /// already checked to be finite).
    DecLit(&'a str),
    StrLit(Cow<'a, str>),
    HexLit(Box<[u8]>),
    BitLit(Box<[u8]>),
    LParen,
    RParen,
    Comma,
    Semicolon,
    Eq,
    NullSafeEq,
    Neq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Arrow,
    ArrowGt,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Question,
    AtAt,
    AndAnd,
    PipePipe,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    Shl,
    Shr,
    // Stage 7:
    At,
    ColonEq,
    Dot,
    LBrace,
    RBrace,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenKind<'a>,
    pub span: Span,
}

/// Sorted list of MySQL 8.4 reserved keywords rejected as unquoted identifiers.
const RESERVED_KEYWORDS: &[&str] = &[
    "ADD",
    "ALL",
    "ALTER",
    "AND",
    "AS",
    "ASC",
    "BETWEEN",
    "BIGINT",
    "BINARY",
    "BLOB",
    "BOTH",
    "BY",
    "CASE",
    "CHANGE",
    "CHAR",
    "CHECK",
    "COLLATE",
    "COLUMN",
    "CONSTRAINT",
    "CONVERT",
    "CREATE",
    "CROSS",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "CURRENT_USER",
    "DATABASE",
    "DATABASES",
    "DECIMAL",
    "DEFAULT",
    "DELETE",
    "DESC",
    "DISTINCT",
    "DIV",
    "DOUBLE",
    "DROP",
    "ELSE",
    "ESCAPED",
    "EXCEPT",
    "EXISTS",
    "EXPLAIN",
    "FALSE",
    "FLOAT",
    "FOR",
    "FORCE",
    "FOREIGN",
    "FROM",
    "FULLTEXT",
    "GENERATED",
    "GRANT",
    "GROUP",
    "HAVING",
    "IF",
    "IGNORE",
    "IN",
    "INDEX",
    "INNER",
    "INSERT",
    "INT",
    "INTEGER",
    "INTERSECT",
    "INTO",
    "IS",
    "JOIN",
    "KEY",
    "KEYS",
    "KILL",
    "LATERAL",
    "LEADING",
    "LEFT",
    "LIKE",
    "LIMIT",
    "LINES",
    "LOAD",
    "LOCK",
    "LONG",
    "LONGBLOB",
    "LONGTEXT",
    "MATCH",
    "MEDIUMINT",
    "MOD",
    "NATURAL",
    "NOT",
    "NULL",
    "NUMERIC",
    "ON",
    "OPTION",
    "OR",
    "ORDER",
    "OUTER",
    "PRECISION",
    "PRIMARY",
    "PROCEDURE",
    "PURGE",
    "RANGE",
    "READ",
    "REAL",
    "REFERENCES",
    "REGEXP",
    "RELEASE",
    "RENAME",
    "REPLACE",
    "REQUIRE",
    "RESTRICT",
    "RETURN",
    "REVOKE",
    "RIGHT",
    "RLIKE",
    "SCHEMA",
    "SCHEMAS",
    "SELECT",
    "SEPARATOR",
    "SET",
    "SHOW",
    "SMALLINT",
    "SPATIAL",
    "SQL",
    "STARTING",
    "STRAIGHT_JOIN",
    "TABLE",
    "TERMINATED",
    "THEN",
    "TINYINT",
    "TO",
    "TRAILING",
    "TRIGGER",
    "TRUE",
    "UNION",
    "UNIQUE",
    "UNLOCK",
    "UNSIGNED",
    "UPDATE",
    "USAGE",
    "USE",
    "USING",
    "UTC_DATE",
    "UTC_TIME",
    "UTC_TIMESTAMP",
    "VALUES",
    "VARBINARY",
    "VARCHAR",
    "VARYING",
    "WHEN",
    "WHERE",
    "WITH",
    "WRITE",
    "XOR",
    "ZEROFILL",
];

const MAX_RESERVED_KEYWORD_LEN: usize = 17;

/// Where the keywords of each letter start and end in [`RESERVED_KEYWORDS`].
const KEYWORDS_BY_LETTER: [(u16, u16); 26] = {
    let mut ranges = [(0u16, 0u16); 26];
    let mut at = 0;
    while at < RESERVED_KEYWORDS.len() {
        let letter = (RESERVED_KEYWORDS[at].as_bytes()[0] - b'A') as usize;
        if ranges[letter].1 == 0 {
            ranges[letter].0 = at as u16;
        }
        at += 1;
        ranges[letter].1 = at as u16;
    }
    ranges
};

/// Returns `true` if `word` (case-insensitively) is a reserved SQL keyword.
pub fn is_reserved_keyword(word: &str) -> bool {
    let bytes = word.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_RESERVED_KEYWORD_LEN || !word.is_ascii() {
        return false;
    }
    let first = bytes[0].to_ascii_uppercase();
    if !first.is_ascii_uppercase() {
        return false;
    }
    let (start, end) = KEYWORDS_BY_LETTER[usize::from(first - b'A')];
    let second = bytes[1].to_ascii_uppercase();
    RESERVED_KEYWORDS[usize::from(start)..usize::from(end)]
        .iter()
        .any(|keyword| {
            keyword.len() == bytes.len()
                && keyword.as_bytes()[1] == second
                && keyword.eq_ignore_ascii_case(word)
        })
}

/// Numeric MySQL version matching `SERVER_VERSION = "8.4.9"` (`MMmmpp` = 80409) for
/// executable versioned comments (`/*!NNNNN ... */`).
pub(crate) const MYSQL_EXEC_COMMENT_VERSION: u32 = 80_409;

/// Parses an optional 5- or 6-digit MySQL version prefix immediately following `/*!`.
/// Returns `Some((version, digit_count))` if 5 or 6 ASCII digits are present (not followed by a
/// 7th digit), or `None` if this is an unversioned `/*! ... */` executable comment.
pub(crate) fn parse_exec_comment_version(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut n = 0usize;
    while start + n < bytes.len() && bytes[start + n].is_ascii_digit() && n <= 6 {
        n += 1;
    }
    if n == 5 || n == 6 {
        let mut ver: u32 = 0;
        for &b in &bytes[start..start + n] {
            ver = ver.saturating_mul(10).saturating_add(u32::from(b - b'0'));
        }
        Some((ver, n))
    } else {
        None
    }
}

/// Streaming zero-copy SQL lexer with exact byte/line/column tracking.
pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    no_backslash_escapes: bool,
    /// `"..."` is a quoted name, not a string.
    ansi_quotes: bool,
    exec_comment_start: Option<Span>,
    saw_comment: bool,
    /// Where the last unreserved or quoted name ended.
    name_end: usize,
    /// The next token is the part after `name.`, which may start with a digit.
    part_next: bool,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str, no_backslash_escapes: bool) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            no_backslash_escapes,
            ansi_quotes: false,
            exec_comment_start: None,
            saw_comment: false,
            name_end: 0,
            part_next: false,
        }
    }

    pub fn with_ansi_quotes(mut self, ansi_quotes: bool) -> Self {
        self.ansi_quotes = ansi_quotes;
        self
    }

    pub fn ansi_quotes(&self) -> bool {
        self.ansi_quotes
    }

    pub fn source(&self) -> &'a str {
        self.src
    }

    pub fn saw_comment(&self) -> bool {
        self.saw_comment
    }

    pub fn in_exec_comment(&self) -> bool {
        self.exec_comment_start.is_some()
    }

    pub(crate) fn exec_comment_offset(&self) -> Option<usize> {
        self.exec_comment_start.map(|span| span.start)
    }

    pub fn no_backslash_escapes(&self) -> bool {
        self.no_backslash_escapes
    }

    pub fn tokenize(mut self) -> Result<Vec<Token<'a>>, SqlError> {
        let mut out = Vec::new();
        loop {
            let tok = self.next_token()?;
            let is_eof = matches!(tok.kind, TokenKind::Eof);
            out.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(out)
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    #[inline]
    fn bump(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else if (b & 0xC0) != 0x80 {
            // Count every ASCII byte and UTF-8 leading byte (skip continuation bytes).
            self.col += 1;
        }
        Some(b)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), SqlError> {
        let len = self.bytes.len();
        loop {
            while self.pos < len {
                let b = self.bytes[self.pos];
                if b == b' ' || b == b'\t' || b == b'\r' {
                    self.pos += 1;
                    self.col += 1;
                } else if b == b'\n' {
                    self.pos += 1;
                    self.line += 1;
                    self.col = 1;
                } else if b.is_ascii_whitespace() {
                    self.pos += 1;
                    self.col += 1;
                } else {
                    break;
                }
            }

            let Some(b) = self.peek() else {
                return Ok(());
            };

            match b {
                b'#' => {
                    self.saw_comment = true;
                    while let Some(ch) = self.bump() {
                        if ch == b'\n' {
                            break;
                        }
                    }
                }
                b'-' if self.peek_at(1) == Some(b'-') => {
                    // MySQL requires whitespace, a control char (<= 0x20), or EOF after `--`.
                    let is_comment = match self.peek_at(2) {
                        None => true,
                        Some(next) => next <= 0x20,
                    };
                    if !is_comment {
                        return Ok(());
                    }
                    self.saw_comment = true;
                    self.bump();
                    self.bump();
                    while let Some(ch) = self.bump() {
                        if ch == b'\n' {
                            break;
                        }
                    }
                }
                b'*' if self.exec_comment_start.is_some() && self.peek_at(1) == Some(b'/') => {
                    self.bump();
                    self.bump();
                    self.exec_comment_start = None;
                }
                b'/' if self.peek_at(1) == Some(b'*') => {
                    let start = self.pos;
                    let start_line = self.line;
                    let start_col = self.col;
                    if matches!(self.peek_at(2), Some(b'M' | b'm')) && self.peek_at(3) == Some(b'!')
                    {
                        let end = (start + 4).min(self.bytes.len());
                        return Err(SqlError::unsupported(
                            "MariaDB executable comments (/*M!...*/) are not supported",
                            Some(Span::new(start, end, start_line, start_col)),
                        ));
                    }
                    self.saw_comment = true;
                    if self.peek_at(2) == Some(b'!') {
                        if self.exec_comment_start.is_some() {
                            // Nested executable comments are not valid in MySQL; let the outer
                            // comment terminate at the first `*/` or report syntax error.
                            self.bump();
                            self.bump();
                            let mut closed = false;
                            while let Some(ch) = self.bump() {
                                if ch == b'*' && self.peek() == Some(b'/') {
                                    self.bump();
                                    closed = true;
                                    break;
                                }
                            }
                            if !closed {
                                return Err(SqlError::syntax(
                                    "Unterminated block comment",
                                    Some(Span::new(start, self.pos, start_line, start_col)),
                                ));
                            }
                            continue;
                        }
                        if let Some((ver, digits)) =
                            parse_exec_comment_version(self.bytes, start + 3)
                        {
                            if ver <= MYSQL_EXEC_COMMENT_VERSION {
                                // Active versioned executable comment: lex interior tokens!
                                self.bump(); // '/'
                                self.bump(); // '*'
                                self.bump(); // '!'
                                for _ in 0..digits {
                                    self.bump();
                                }
                                self.exec_comment_start =
                                    Some(Span::new(start, self.pos, start_line, start_col));
                                continue;
                            }
                            // Future version (`ver > 80409`): skip as a normal block comment!
                        } else {
                            // Unversioned `/*! ... */`: always execute interior tokens!
                            self.bump(); // '/'
                            self.bump(); // '*'
                            self.bump(); // '!'
                            self.exec_comment_start =
                                Some(Span::new(start, self.pos, start_line, start_col));
                            continue;
                        }
                    }
                    self.bump();
                    self.bump();
                    let mut closed = false;
                    while let Some(ch) = self.bump() {
                        if ch == b'*' && self.peek() == Some(b'/') {
                            self.bump();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(SqlError::syntax(
                            "Unterminated block comment",
                            Some(Span::new(start, self.pos, start_line, start_col)),
                        ));
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    /// The name right after the `@` of an account, which needs no quotes even where it is no
    /// name otherwise, as in `root@127.0.0.1`.
    pub(crate) fn next_host_name(&mut self) -> Option<Token<'a>> {
        let (start, line, col) = (self.pos, self.line, self.col);
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$'))
        {
            self.bump();
        }
        (self.pos > start).then(|| Token {
            kind: TokenKind::Word(&self.src[start..self.pos]),
            span: Span::new(start, self.pos, line, col),
        })
    }

    /// Reads the next token from the stream.
    pub fn next_token(&mut self) -> Result<Token<'a>, SqlError> {
        self.skip_whitespace_and_comments()?;

        let start = self.pos;
        let line = self.line;
        let col = self.col;

        let Some(b) = self.peek() else {
            if let Some(open_span) = self.exec_comment_start {
                return Err(SqlError::syntax(
                    "Unterminated block comment",
                    Some(Span::new(
                        open_span.start,
                        self.pos,
                        open_span.line,
                        open_span.column,
                    )),
                ));
            }
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span::new(start, start, line, col),
            });
        };

        let kind = match b {
            b'(' => {
                self.bump();
                TokenKind::LParen
            }
            b')' => {
                self.bump();
                TokenKind::RParen
            }
            b',' => {
                self.bump();
                TokenKind::Comma
            }
            b';' => {
                self.bump();
                TokenKind::Semicolon
            }
            b'=' => {
                self.bump();
                TokenKind::Eq
            }
            b'!' if self.peek_at(1) == Some(b'=') => {
                self.bump();
                self.bump();
                TokenKind::Neq
            }
            b'<' => {
                self.bump();
                match self.peek() {
                    Some(b'=') => {
                        self.bump();
                        if self.peek() == Some(b'>') {
                            self.bump();
                            TokenKind::NullSafeEq
                        } else {
                            TokenKind::LtEq
                        }
                    }
                    Some(b'>') => {
                        self.bump();
                        TokenKind::Neq
                    }
                    Some(b'<') => {
                        self.bump();
                        TokenKind::Shl
                    }
                    _ => TokenKind::Lt,
                }
            }
            b'>' => {
                self.bump();
                if self.peek() == Some(b'=') {
                    self.bump();
                    TokenKind::GtEq
                } else if self.peek() == Some(b'>') {
                    self.bump();
                    TokenKind::Shr
                } else {
                    TokenKind::Gt
                }
            }
            b'!' => {
                self.bump();
                // MySQL reads `!!` as one `!`.
                if self.peek() == Some(b'!') && self.peek_at(1) != Some(b'=') {
                    self.bump();
                }
                TokenKind::Bang
            }
            b'&' | b'|' if self.peek_at(1) == Some(b) => {
                self.bump();
                self.bump();
                if b == b'&' {
                    TokenKind::AndAnd
                } else {
                    TokenKind::PipePipe
                }
            }
            b'&' => {
                self.bump();
                TokenKind::Amp
            }
            b'|' => {
                self.bump();
                TokenKind::Pipe
            }
            b'^' => {
                self.bump();
                TokenKind::Caret
            }
            b'~' => {
                self.bump();
                TokenKind::Tilde
            }
            b'{' => {
                self.bump();
                TokenKind::LBrace
            }
            b'}' => {
                self.bump();
                TokenKind::RBrace
            }
            b'+' => {
                self.bump();
                TokenKind::Plus
            }
            b'-' if self.peek_at(1) == Some(b'>') => {
                self.bump();
                self.bump();
                if self.peek() == Some(b'>') {
                    self.bump();
                    TokenKind::ArrowGt
                } else {
                    TokenKind::Arrow
                }
            }
            b'-' => {
                self.bump();
                TokenKind::Minus
            }
            b'*' => {
                self.bump();
                TokenKind::Star
            }
            b'/' => {
                self.bump();
                TokenKind::Slash
            }
            b'%' => {
                self.bump();
                TokenKind::Percent
            }
            b'?' => {
                self.bump();
                TokenKind::Question
            }
            // `name.1e3` names a column; anywhere else `.5` is a number.
            b'.' if self.peek_at(1).is_some_and(|c| c.is_ascii_digit())
                && !(start > 0 && start == self.name_end) =>
            {
                self.lex_leading_dot_decimal(start, line, col)?
            }
            b'.' => {
                self.part_next = start > 0 && start == self.name_end;
                self.bump();
                TokenKind::Dot
            }
            b'@' if self.peek_at(1) == Some(b'@') => {
                self.bump();
                self.bump();
                TokenKind::AtAt
            }
            // Stage 7: single '@' for `'user'@'host'` account specifiers and `@var` user vars.
            b'@' => {
                self.bump();
                TokenKind::At
            }
            b':' if self.peek_at(1) == Some(b'=') => {
                self.bump();
                self.bump();
                TokenKind::ColonEq
            }
            b'\'' => self.lex_string(start, line, col)?,
            b'"' => {
                let kind = self.lex_string(start, line, col)?;
                match kind {
                    TokenKind::StrLit(s) if self.ansi_quotes => TokenKind::QuotedIdent(s),
                    other => other,
                }
            }
            b'`' => self.lex_quoted_ident(start, line, col)?,
            b'0' if matches!(self.peek_at(1), Some(b'x' | b'X'))
                && self.peek_at(2).is_some_and(|c| c.is_ascii_hexdigit()) =>
            {
                self.lex_0x_hex(start, line, col)?
            }
            b'0' if matches!(self.peek_at(1), Some(b'b' | b'B'))
                && matches!(self.peek_at(2), Some(b'0' | b'1')) =>
            {
                self.lex_0b_bit(start, line, col)?
            }
            b'0'..=b'9' if self.part_next => self.lex_word(),
            b'0'..=b'9' => self.lex_number(start, line, col)?,
            b'X' | b'x' if self.peek_at(1) == Some(b'\'') => {
                self.lex_x_quoted_hex(start, line, col)?
            }
            b'B' | b'b' if self.peek_at(1) == Some(b'\'') => {
                self.lex_b_quoted_bit(start, line, col)?
            }
            _ if is_ident_start_byte(b, &self.src[self.pos..]) => self.lex_word(),
            _ => {
                let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                let end = start + ch.len_utf8();
                return Err(SqlError::syntax(
                    format!("Unexpected character '{ch}' at line {line} column {col}"),
                    Some(Span::new(start, end, line, col)),
                ));
            }
        };

        match &kind {
            TokenKind::Word(w) if !is_reserved_keyword(w) => self.name_end = self.pos,
            TokenKind::QuotedIdent(_) => self.name_end = self.pos,
            _ => {}
        }
        if !matches!(kind, TokenKind::Dot) {
            self.part_next = false;
        }

        Ok(Token {
            kind,
            span: Span::new(start, self.pos, line, col),
        })
    }

    fn lex_string(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        // A name in double quotes takes no escapes.
        let quote = self.bytes[self.pos];
        let escapes = !self.no_backslash_escapes && !(quote == b'"' && self.ansi_quotes);
        self.bump(); // opening quote
        let content_start = self.pos;
        let mut owned: Option<String> = None;

        while let Some(b) = self.peek() {
            if b == quote {
                if self.peek_at(1) == Some(quote) {
                    let buf = owned.get_or_insert_with(|| self.src[content_start..self.pos].into());
                    buf.push(quote as char);
                    self.bump();
                    self.bump();
                } else {
                    let content_end = self.pos;
                    self.bump(); // closing '\''
                    let value = match owned {
                        Some(s) => Cow::Owned(s),
                        None => Cow::Borrowed(&self.src[content_start..content_end]),
                    };
                    return Ok(TokenKind::StrLit(value));
                }
            } else if b == b'\\' && escapes {
                let buf = owned.get_or_insert_with(|| self.src[content_start..self.pos].into());
                self.bump(); // '\\'
                let Some(next_ch) = self.src[self.pos..].chars().next() else {
                    return Err(SqlError::syntax(
                        "Unterminated string literal",
                        Some(Span::new(start, self.pos, line, col)),
                    ));
                };
                for _ in 0..next_ch.len_utf8() {
                    self.bump();
                }
                match next_ch {
                    '\'' => buf.push('\''),
                    '"' => buf.push('"'),
                    '\\' => buf.push('\\'),
                    'n' => buf.push('\n'),
                    'r' => buf.push('\r'),
                    't' => buf.push('\t'),
                    '0' => buf.push('\0'),
                    'b' => buf.push('\x08'),
                    'Z' => buf.push('\x1A'),
                    '%' | '_' => {
                        buf.push('\\');
                        buf.push(next_ch);
                    }
                    other => buf.push(other),
                }
            } else if let Some(buf) = owned.as_mut() {
                if b < 0x80 {
                    self.bump();
                    buf.push(b as char);
                } else {
                    let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                    for _ in 0..ch.len_utf8() {
                        self.bump();
                    }
                    buf.push(ch);
                }
            } else {
                self.bump();
            }
        }

        Err(SqlError::syntax(
            "Unterminated string literal",
            Some(Span::new(start, self.pos, line, col)),
        ))
    }

    fn lex_quoted_ident(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // opening '`'
        let content_start = self.pos;
        let mut owned: Option<String> = None;

        while let Some(b) = self.peek() {
            if b == b'`' {
                if self.peek_at(1) == Some(b'`') {
                    let buf = owned.get_or_insert_with(|| self.src[content_start..self.pos].into());
                    buf.push('`');
                    self.bump();
                    self.bump();
                } else {
                    let content_end = self.pos;
                    self.bump(); // closing '`'
                    let value = match owned {
                        Some(s) => Cow::Owned(s),
                        None => Cow::Borrowed(&self.src[content_start..content_end]),
                    };
                    if value.is_empty() {
                        return Err(SqlError::syntax(
                            "Incorrect identifier name ''",
                            Some(Span::new(start, self.pos, line, col)),
                        ));
                    }
                    return Ok(TokenKind::QuotedIdent(value));
                }
            } else if let Some(buf) = owned.as_mut() {
                if b < 0x80 {
                    self.bump();
                    buf.push(b as char);
                } else {
                    let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                    for _ in 0..ch.len_utf8() {
                        self.bump();
                    }
                    buf.push(ch);
                }
            } else {
                self.bump();
            }
        }

        Err(SqlError::syntax(
            "Unterminated quoted identifier",
            Some(Span::new(start, self.pos, line, col)),
        ))
    }

    /// Moves past the run of ASCII digits at the cursor.
    fn skip_digits(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
    }

    /// Takes `e[+-]digits` at the cursor, if it is there, and checks the number is finite.
    fn lex_exponent(&mut self, start: usize, line: usize, col: usize) -> Result<bool, SqlError> {
        if !matches!(self.peek(), Some(b'e' | b'E')) {
            return Ok(false);
        }
        let first_digit = 1 + usize::from(matches!(self.peek_at(1), Some(b'+' | b'-')));
        if !self
            .peek_at(first_digit)
            .is_some_and(|c| c.is_ascii_digit())
        {
            return Ok(false);
        }
        for _ in 0..first_digit {
            self.bump();
        }
        self.skip_digits();
        let text = &self.src[start..self.pos];
        if !text.parse::<f64>().is_ok_and(f64::is_finite) {
            return Err(SqlError::illegal_double(
                text,
                Some(Span::new(start, self.pos, line, col)),
            ));
        }
        Ok(true)
    }

    fn lex_leading_dot_decimal(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // '.'
        self.skip_digits();
        self.lex_exponent(start, line, col)?;
        Ok(TokenKind::DecLit(&self.src[start..self.pos]))
    }

    fn lex_number(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.skip_digits();
        let mut exact_integer = true;
        if self.peek() == Some(b'.') {
            self.bump();
            self.skip_digits();
            exact_integer = false;
        }
        if self.lex_exponent(start, line, col)? {
            return Ok(TokenKind::DecLit(&self.src[start..self.pos]));
        }
        if exact_integer {
            // As in MySQL, digits running into letters are a name (`1e`, `1end`, `12abc`).
            let rest = &self.src[self.pos..];
            if self
                .peek()
                .is_some_and(|c| c.is_ascii_digit() || is_ident_start_byte(c, rest))
            {
                self.pos = start;
                self.col = col;
                return Ok(self.lex_word());
            }
            if let Ok(value) = self.src[start..self.pos].parse::<u64>() {
                return Ok(TokenKind::IntLit(u128::from(value)));
            }
        }
        Ok(TokenKind::DecLit(&self.src[start..self.pos]))
    }

    fn lex_0x_hex(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // '0'
        self.bump(); // 'x'
        let digits_start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
            self.bump();
        }
        // Reject invalid hex identifier suffix like `0x1g`.
        if self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(SqlError::syntax(
                format!(
                    "Invalid hexadecimal literal near '{}'",
                    &self.src[start..self.pos + 1]
                ),
                Some(Span::new(start, self.pos + 1, line, col)),
            ));
        }
        let hex_bytes = &self.bytes[digits_start..self.pos];
        let decoded = decode_hex_digits(hex_bytes, true).ok_or_else(|| {
            SqlError::syntax(
                "Invalid hexadecimal literal",
                Some(Span::new(start, self.pos, line, col)),
            )
        })?;
        Ok(TokenKind::HexLit(decoded.into_boxed_slice()))
    }

    fn lex_x_quoted_hex(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // 'X' / 'x'
        self.bump(); // '\''
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let digits_end = self.pos;
                self.bump(); // closing '\''
                let hex_bytes = &self.bytes[digits_start..digits_end];
                if !hex_bytes.len().is_multiple_of(2) {
                    return Err(SqlError::syntax(
                        "X'...' hexadecimal literal must contain an even number of hex digits",
                        Some(Span::new(start, self.pos, line, col)),
                    ));
                }
                let decoded = decode_hex_digits(hex_bytes, false).ok_or_else(|| {
                    SqlError::syntax(
                        "Invalid hexadecimal digit inside X'...' literal",
                        Some(Span::new(start, self.pos, line, col)),
                    )
                })?;
                return Ok(TokenKind::HexLit(decoded.into_boxed_slice()));
            }
            self.bump();
        }
        Err(SqlError::syntax(
            "Unterminated hexadecimal literal",
            Some(Span::new(start, self.pos, line, col)),
        ))
    }

    fn lex_0b_bit(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // '0'
        self.bump(); // 'b' / 'B'
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0' | b'1')) {
            self.bump();
        }
        if self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return Err(SqlError::syntax(
                format!(
                    "Invalid bit literal near '{}'",
                    &self.src[start..self.pos + 1]
                ),
                Some(Span::new(start, self.pos + 1, line, col)),
            ));
        }
        let bits = &self.bytes[digits_start..self.pos];
        decode_bit_digits(bits, start, self.pos, line, col)
    }

    fn lex_b_quoted_bit(
        &mut self,
        start: usize,
        line: usize,
        col: usize,
    ) -> Result<TokenKind<'a>, SqlError> {
        self.bump(); // 'b' / 'B'
        self.bump(); // '\''
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let digits_end = self.pos;
                self.bump(); // closing '\''
                let bits = &self.bytes[digits_start..digits_end];
                return decode_bit_digits(bits, start, self.pos, line, col);
            }
            self.bump();
        }
        Err(SqlError::syntax(
            "Unterminated bit literal",
            Some(Span::new(start, self.pos, line, col)),
        ))
    }

    fn lex_word(&mut self) -> TokenKind<'a> {
        let start = self.pos;
        let bytes = self.bytes;
        let len = bytes.len();
        let mut p = self.pos;

        while p < len {
            let b = bytes[p];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                p += 1;
            } else if b >= 0x80 {
                self.col += p - self.pos;
                self.pos = p;
                let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                if ch.is_alphanumeric() || ch == '_' {
                    self.pos += ch.len_utf8();
                    self.col += 1;
                    p = self.pos;
                } else {
                    return TokenKind::Word(&self.src[start..self.pos]);
                }
            } else {
                break;
            }
        }
        self.col += p - self.pos;
        self.pos = p;
        TokenKind::Word(&self.src[start..self.pos])
    }
}

/// A bit literal is the binary string of its bits, like a hexadecimal literal.
#[inline]
fn decode_bit_digits<'a>(
    bits: &[u8],
    start: usize,
    end: usize,
    line: usize,
    col: usize,
) -> Result<TokenKind<'a>, SqlError> {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (at, digit) in bits.iter().rev().enumerate() {
        match digit {
            b'0' => {}
            b'1' => {
                let byte = bytes.len() - 1 - at / 8;
                bytes[byte] |= 1 << (at % 8);
            }
            _ => {
                return Err(SqlError::syntax(
                    "Invalid digit inside bit literal (expected '0' or '1')",
                    Some(Span::new(start, end, line, col)),
                ));
            }
        }
    }
    Ok(TokenKind::BitLit(bytes.into_boxed_slice()))
}

pub fn decode_hex_digits(hex: &[u8], allow_odd: bool) -> Option<Vec<u8>> {
    #[inline]
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    if !allow_odd && !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len().div_ceil(2));
    let mut i = 0usize;
    if !hex.len().is_multiple_of(2) {
        out.push(nibble(hex[0])?);
        i = 1;
    }
    while i < hex.len() {
        let hi = nibble(hex[i])?;
        let lo = nibble(hex[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[inline]
fn is_ident_start_byte(b: u8, rest: &str) -> bool {
    if b < 0x80 {
        b.is_ascii_alphabetic() || b == b'_' || b == b'$'
    } else {
        rest.chars()
            .next()
            .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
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
pub fn take_next_statement(remaining: &str, no_backslash_escapes: bool) -> Option<(&str, &str)> {
    take_next_statement_inner(remaining, no_backslash_escapes, false)
}

/// Variant of [`take_next_statement`] used by `COM_QUERY` execution so semicolon-terminated
/// comment-only segments (e.g. `/* comment */;` or `SELECT 1; /* comment */;`) are returned to
/// the parser (producing `OK` via `Statement::EmptyComment`), while bare `;`, `;;`, and `; SELECT 1`
/// still return `""` (`1065 Query was empty`).
pub fn take_next_statement_for_exec(
    remaining: &str,
    no_backslash_escapes: bool,
) -> Option<(&str, &str)> {
    take_next_statement_inner(remaining, no_backslash_escapes, true)
}

fn take_next_statement_inner(
    remaining: &str,
    no_backslash_escapes: bool,
    preserve_comment_only: bool,
) -> Option<(&str, &str)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HeaderState {
        Start,
        AfterCreate,
        AfterDefiner,
        AfterDefinerUser,
        AfterDefinerAt,
        InTriggerHeader,
        AfterFor,
        AfterForEach,
        AfterForEachRow,
        NotTrigger,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockKind {
        Begin,
        If,
        Case,
    }
    fn active_exec_comment_prefix_len(bytes: &[u8], start: usize) -> Option<usize> {
        if bytes.get(start) == Some(&b'/')
            && bytes.get(start + 1) == Some(&b'*')
            && bytes.get(start + 2) == Some(&b'!')
        {
            match parse_exec_comment_version(bytes, start + 3) {
                Some((ver, digits)) if ver <= MYSQL_EXEC_COMMENT_VERSION => Some(3 + digits),
                Some(_) => None,
                None => Some(3),
            }
        } else {
            None
        }
    }
    fn next_word_is_eq_ci(bytes: &[u8], start: usize, kw: &[u8]) -> bool {
        let mut j = start;
        let len = bytes.len();
        while j < len {
            let b = bytes[j];
            if b.is_ascii_whitespace() {
                j += 1;
            } else if b == b'#' {
                j += 1;
                while j < len && bytes[j] != b'\n' {
                    j += 1;
                }
            } else if b == b'-' && j + 1 < len && bytes[j + 1] == b'-' {
                if bytes.get(j + 2).is_none_or(|&n| n <= 0x20) {
                    j += 2;
                    while j < len && bytes[j] != b'\n' {
                        j += 1;
                    }
                } else {
                    break;
                }
            } else if b == b'/' && j + 1 < len && bytes[j + 1] == b'*' {
                if let Some(skip) = active_exec_comment_prefix_len(bytes, j) {
                    j += skip;
                    continue;
                }
                j += 2;
                while j + 1 < len && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                    j += 1;
                }
                j = (j + 2).min(len);
            } else if b == b'*' && j + 1 < len && bytes[j + 1] == b'/' {
                j += 2;
            } else {
                break;
            }
        }
        let end = j + kw.len();
        if end > len {
            return false;
        }
        if !bytes[j..end].eq_ignore_ascii_case(kw) {
            return false;
        }
        bytes
            .get(end)
            .is_none_or(|&c| !(c.is_ascii_alphanumeric() || c == b'_' || c == b'$'))
    }
    fn next_sig_byte(bytes: &[u8], start: usize) -> Option<u8> {
        let mut j = start;
        let len = bytes.len();
        while j < len {
            let b = bytes[j];
            if b.is_ascii_whitespace() {
                j += 1;
            } else if b == b'#' {
                j += 1;
                while j < len && bytes[j] != b'\n' {
                    j += 1;
                }
            } else if b == b'-' && j + 1 < len && bytes[j + 1] == b'-' {
                if bytes.get(j + 2).is_none_or(|&n| n <= 0x20) {
                    j += 2;
                    while j < len && bytes[j] != b'\n' {
                        j += 1;
                    }
                } else {
                    return Some(b);
                }
            } else if b == b'/' && j + 1 < len && bytes[j + 1] == b'*' {
                if let Some(skip) = active_exec_comment_prefix_len(bytes, j) {
                    j += skip;
                    continue;
                }
                j += 2;
                while j + 1 < len && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                    j += 1;
                }
                j = (j + 2).min(len);
            } else if b == b'*' && j + 1 < len && bytes[j + 1] == b'/' {
                j += 2;
            } else {
                return Some(b);
            }
        }
        None
    }

    let bytes = remaining.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut has_content = false;
    let mut saw_comment = false;
    let mut header_state = HeaderState::Start;
    let mut saw_trigger_kw = false;
    let mut blocks: Vec<BlockKind> = Vec::new();
    let mut at_stmt_start = false;
    let mut skip_next_if_after_end = false;
    let mut after_order_kw = false;
    let mut after_dot = false;
    let mut in_exec_comment = false;

    while i < len {
        let b = bytes[i];
        match b {
            b if b.is_ascii_whitespace() => {
                i += 1;
            }
            b';' => {
                after_dot = false;
                if !blocks.is_empty() || in_exec_comment {
                    at_stmt_start = true;
                    i += 1;
                    continue;
                }
                let stmt = if has_content || (preserve_comment_only && saw_comment) {
                    remaining[..i].trim()
                } else {
                    ""
                };
                return Some((stmt, &remaining[i + 1..]));
            }
            b'\'' => {
                has_content = true;
                after_dot = false;
                if blocks.is_empty() {
                    if header_state == HeaderState::AfterDefiner {
                        header_state = HeaderState::AfterDefinerUser;
                    } else if header_state == HeaderState::AfterDefinerAt {
                        header_state = HeaderState::InTriggerHeader;
                    }
                } else {
                    at_stmt_start = false;
                }
                i += 1;
                while i < len {
                    let c = bytes[i];
                    if c == b'\'' {
                        if i + 1 < len && bytes[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else if c == b'\\' && !no_backslash_escapes {
                        i += 1;
                        if i < len {
                            // Advance past one full UTF-8 character.
                            let ch_len = remaining[i..].chars().next().map_or(1, char::len_utf8);
                            i += ch_len;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                has_content = true;
                after_dot = false;
                if blocks.is_empty() {
                    if header_state == HeaderState::AfterDefiner {
                        header_state = HeaderState::AfterDefinerUser;
                    } else if header_state == HeaderState::AfterDefinerAt {
                        header_state = HeaderState::InTriggerHeader;
                    } else if header_state == HeaderState::AfterForEachRow && after_order_kw {
                        after_order_kw = false;
                    }
                } else {
                    at_stmt_start = false;
                }
                i += 1;
                while i < len {
                    if bytes[i] == b'`' {
                        if i + 1 < len && bytes[i + 1] == b'`' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'#' => {
                saw_comment = true;
                i += 1;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                let is_comment = match bytes.get(i + 2) {
                    None => true,
                    Some(&next) => next <= 0x20,
                };
                if is_comment {
                    saw_comment = true;
                    i += 2;
                    while i < len && bytes[i] != b'\n' {
                        i += 1;
                    }
                } else {
                    has_content = true;
                    i += 1;
                }
            }
            b'*' if in_exec_comment && i + 1 < len && bytes[i + 1] == b'/' => {
                in_exec_comment = false;
                i += 2;
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                saw_comment = true;
                if let Some(skip) = active_exec_comment_prefix_len(bytes, i) {
                    has_content = true;
                    in_exec_comment = true;
                    i += skip;
                    continue;
                }
                let is_maria_exec = matches!(bytes.get(i + 2), Some(b'M' | b'm'))
                    && bytes.get(i + 3) == Some(&b'!');
                if is_maria_exec {
                    has_content = true;
                }
                i += 2;
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    // Preserve unclosed block comment so parser emits Syntax error.
                    has_content = true;
                }
            }
            _ => {
                has_content = true;
                if header_state == HeaderState::AfterDefinerAt
                    && blocks.is_empty()
                    && (b.is_ascii_alphanumeric() || matches!(b, b'_' | b'%' | b':' | b'.'))
                {
                    after_dot = false;
                    while i < len
                        && (bytes[i].is_ascii_alphanumeric()
                            || matches!(bytes[i], b'_' | b'$' | b'%' | b'-' | b':' | b'.'))
                    {
                        i += 1;
                    }
                    header_state = HeaderState::InTriggerHeader;
                } else if b.is_ascii_alphabetic() || b == b'_' {
                    let word_start = i;
                    i += 1;
                    while i < len
                        && (bytes[i].is_ascii_alphanumeric()
                            || bytes[i] == b'_'
                            || bytes[i] == b'$')
                    {
                        i += 1;
                    }
                    let word = &bytes[word_start..i];
                    let was_after_dot = after_dot;
                    after_dot = false;
                    if !blocks.is_empty() {
                        if skip_next_if_after_end {
                            skip_next_if_after_end = false;
                            if word.eq_ignore_ascii_case(b"IF") {
                                continue;
                            }
                        }
                        if word.eq_ignore_ascii_case(b"END") {
                            if !was_after_dot && next_word_is_eq_ci(bytes, i, b"IF") {
                                skip_next_if_after_end = true;
                                if let Some(pos) = blocks.iter().rposition(|&k| k == BlockKind::If)
                                {
                                    blocks.truncate(pos);
                                }
                                at_stmt_start = false;
                            } else if !was_after_dot && let Some(top) = blocks.last().copied() {
                                if top == BlockKind::Case {
                                    blocks.pop();
                                } else if at_stmt_start
                                    || next_sig_byte(bytes, i).is_none()
                                    || next_word_is_eq_ci(bytes, i, b"END")
                                    || next_word_is_eq_ci(bytes, i, b"IF")
                                {
                                    if top == BlockKind::Begin {
                                        blocks.pop();
                                    } else if let Some(pos) = blocks.iter().rposition(|&k| {
                                        k == BlockKind::Case || k == BlockKind::Begin
                                    }) {
                                        blocks.truncate(pos);
                                    }
                                }
                                at_stmt_start = false;
                            } else {
                                at_stmt_start = false;
                            }
                        } else if word.eq_ignore_ascii_case(b"CASE") {
                            if !was_after_dot {
                                blocks.push(BlockKind::Case);
                            }
                            at_stmt_start = false;
                        } else if word.eq_ignore_ascii_case(b"BEGIN") {
                            if !was_after_dot
                                && at_stmt_start
                                && next_sig_byte(bytes, i) != Some(b';')
                                && !next_word_is_eq_ci(bytes, i, b"WORK")
                                && !next_word_is_eq_ci(bytes, i, b"TRANSACTION")
                            {
                                blocks.push(BlockKind::Begin);
                                at_stmt_start = true;
                            } else {
                                at_stmt_start = false;
                            }
                        } else if word.eq_ignore_ascii_case(b"IF")
                            && !was_after_dot
                            && at_stmt_start
                        {
                            blocks.push(BlockKind::If);
                            at_stmt_start = false;
                        } else if (word.eq_ignore_ascii_case(b"THEN")
                            || word.eq_ignore_ascii_case(b"ELSE"))
                            && !was_after_dot
                        {
                            if blocks.last() == Some(&BlockKind::If) {
                                at_stmt_start = true;
                            }
                        } else {
                            at_stmt_start = false;
                        }
                    } else {
                        if header_state == HeaderState::AfterDefinerUser {
                            header_state = HeaderState::InTriggerHeader;
                        }
                        match header_state {
                            HeaderState::Start => {
                                if word.eq_ignore_ascii_case(b"CREATE") {
                                    header_state = HeaderState::AfterCreate;
                                } else {
                                    header_state = HeaderState::NotTrigger;
                                }
                            }
                            HeaderState::AfterCreate => {
                                if word.eq_ignore_ascii_case(b"TRIGGER") {
                                    saw_trigger_kw = true;
                                    header_state = HeaderState::InTriggerHeader;
                                } else if word.eq_ignore_ascii_case(b"DEFINER") {
                                    header_state = HeaderState::AfterDefiner;
                                } else {
                                    header_state = HeaderState::NotTrigger;
                                }
                            }
                            HeaderState::AfterDefiner => {
                                if word.eq_ignore_ascii_case(b"CURRENT_USER") {
                                    header_state = HeaderState::InTriggerHeader;
                                } else {
                                    header_state = HeaderState::AfterDefinerUser;
                                }
                            }
                            HeaderState::AfterDefinerUser => unreachable!(),
                            HeaderState::AfterDefinerAt => {
                                header_state = HeaderState::InTriggerHeader;
                            }
                            HeaderState::InTriggerHeader => {
                                if word.eq_ignore_ascii_case(b"TRIGGER") {
                                    saw_trigger_kw = true;
                                } else if !saw_trigger_kw
                                    && (word.eq_ignore_ascii_case(b"VIEW")
                                        || word.eq_ignore_ascii_case(b"TABLE")
                                        || word.eq_ignore_ascii_case(b"INDEX")
                                        || word.eq_ignore_ascii_case(b"DATABASE")
                                        || word.eq_ignore_ascii_case(b"SCHEMA")
                                        || word.eq_ignore_ascii_case(b"USER"))
                                {
                                    header_state = HeaderState::NotTrigger;
                                } else if saw_trigger_kw && word.eq_ignore_ascii_case(b"FOR") {
                                    header_state = HeaderState::AfterFor;
                                }
                            }
                            HeaderState::AfterFor => {
                                if word.eq_ignore_ascii_case(b"EACH") {
                                    header_state = HeaderState::AfterForEach;
                                } else {
                                    header_state = HeaderState::InTriggerHeader;
                                }
                            }
                            HeaderState::AfterForEach => {
                                if word.eq_ignore_ascii_case(b"ROW") {
                                    header_state = HeaderState::AfterForEachRow;
                                } else {
                                    header_state = HeaderState::InTriggerHeader;
                                }
                            }
                            HeaderState::AfterForEachRow => {
                                if after_order_kw {
                                    after_order_kw = false;
                                } else if word.eq_ignore_ascii_case(b"BEGIN") {
                                    blocks.push(BlockKind::Begin);
                                    at_stmt_start = true;
                                } else if word.eq_ignore_ascii_case(b"FOLLOWS")
                                    || word.eq_ignore_ascii_case(b"PRECEDES")
                                {
                                    after_order_kw = true;
                                } else {
                                    // Single-statement trigger body.
                                    header_state = HeaderState::NotTrigger;
                                }
                            }
                            HeaderState::NotTrigger => {}
                        }
                    }
                } else {
                    after_dot = b == b'.';
                    if blocks.is_empty() {
                        if header_state == HeaderState::AfterDefinerUser {
                            if b == b'@' {
                                header_state = HeaderState::AfterDefinerAt;
                            } else {
                                header_state = HeaderState::InTriggerHeader;
                            }
                        } else if header_state == HeaderState::AfterDefiner && b != b'=' {
                            header_state = HeaderState::InTriggerHeader;
                        }
                    } else if b != b'(' {
                        // Non-word tokens end stmt start.
                        at_stmt_start = false;
                    }
                    i += 1;
                }
            }
        }
    }

    if has_content {
        let tail = remaining.trim();
        if !tail.is_empty() {
            return Some((tail, ""));
        }
    }
    None
}

/// Splits a multi-statement SQL script into individual statement slices.
///
/// Semicolons inside single-quoted strings, backtick-quoted identifiers, `--` line comments,
/// `#` line comments, and `/* ... */` block comments never split a statement.
/// Empty statements containing only whitespace and regular comments are omitted; malformed
/// slices (such as unclosed strings/comments or executable comments) are preserved so the
/// parser can report structured diagnostics.
pub fn split_statements(script: &str, no_backslash_escapes: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut remaining = script;
    while let Some((stmt, rest)) = take_next_statement(remaining, no_backslash_escapes) {
        if !stmt.is_empty() {
            out.push(stmt);
        }
        remaining = rest;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_keywords_table_is_strictly_sorted_and_bounded() {
        for pair in RESERVED_KEYWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "RESERVED_KEYWORDS not strictly sorted at {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
        for kw in RESERVED_KEYWORDS {
            assert!(
                kw.len() <= MAX_RESERVED_KEYWORD_LEN,
                "keyword {kw} exceeds MAX_RESERVED_KEYWORD_LEN"
            );
            assert!(is_reserved_keyword(kw));
            assert!(is_reserved_keyword(&kw.to_ascii_lowercase()));
        }
        assert!(!is_reserved_keyword("stock"));
        assert!(!is_reserved_keyword("item"));
        assert!(!is_reserved_keyword("qty"));
        assert!(!is_reserved_keyword("id"));
    }

    #[test]
    fn multiline_utf8_spans_are_exact() {
        let sql = "SELECT 'café',\n  qty FROM stock;";
        let mut lex = Lexer::new(sql, false);
        let t1 = lex.next_token().unwrap();
        assert_eq!(t1.span, Span::new(0, 6, 1, 1));
        let t2 = lex.next_token().unwrap();
        assert_eq!(t2.kind, TokenKind::StrLit(Cow::Borrowed("café")));
        assert_eq!(t2.span.line, 1);
        assert_eq!(t2.span.column, 8);
        let _comma = lex.next_token().unwrap();
        let t_qty = lex.next_token().unwrap();
        assert_eq!(t_qty.kind, TokenKind::Word("qty"));
        assert_eq!(t_qty.span.line, 2);
        assert_eq!(t_qty.span.column, 3);
    }

    #[test]
    fn split_statements_respects_quotes_backticks_and_comments() {
        let script = "\
            SELECT 'a;b';\n\
            -- line;comment\n\
            #\tcomment;2\n\
            /* block;comment */ SELECT `col;name` FROM t;\n\
            SELECT 1; --\n";
        let stmts = split_statements(script, false);
        assert_eq!(stmts.len(), 3);
        assert_eq!(stmts[0], "SELECT 'a;b'");
        assert!(stmts[1].ends_with("/* block;comment */ SELECT `col;name` FROM t"));
        assert_eq!(stmts[2], "SELECT 1");
    }

    #[test]
    fn executable_comments_and_colon_eq_lexing() {
        let lex_all = |sql: &str| -> Result<Vec<String>, SqlError> {
            let mut l = Lexer::new(sql, false);
            let mut out = Vec::new();
            loop {
                let tok = l.next_token()?;
                if tok.kind == TokenKind::Eof {
                    break;
                }
                out.push(format!("{:?}", tok.kind));
            }
            Ok(out)
        };

        // Unversioned and version <= 80409 execute interior tokens.
        assert_eq!(
            lex_all("SELECT 1 /*! + 2 */").unwrap(),
            lex_all("SELECT 1 + 2").unwrap()
        );
        assert_eq!(
            lex_all("SELECT 1 /*!80000 + 2 */").unwrap(),
            lex_all("SELECT 1 + 2").unwrap()
        );
        assert_eq!(
            lex_all("SELECT 1 /*!80409 + 2 */").unwrap(),
            lex_all("SELECT 1 + 2").unwrap()
        );
        // Future versions (> 80409, 5-digit or 6-digit) skip as comment.
        assert_eq!(
            lex_all("SELECT 1 /*!80410 + 2 */").unwrap(),
            lex_all("SELECT 1").unwrap()
        );
        assert_eq!(
            lex_all("SELECT 1 /*!99999 + 2 */").unwrap(),
            lex_all("SELECT 1").unwrap()
        );
        assert_eq!(
            lex_all("SELECT 1 /*!100000 + 2 */").unwrap(),
            lex_all("SELECT 1").unwrap()
        );
        // MariaDB executable comments remain rejected with 1235.
        let err = lex_all("SELECT 1 /*M! + 2 */").unwrap_err();
        assert_eq!(err.errno, 1235);
        // Unclosed executable comment returns syntax error.
        assert!(lex_all("SELECT 1 /*!80000 + 2").is_err());
        // Assignment operator `:=` lexes as ColonEq.
        assert!(
            lex_all("SELECT @a := 1")
                .unwrap()
                .iter()
                .any(|s| s == "ColonEq")
        );
        // split_statements handles active vs future executable comments.
        let split = split_statements(
            "/*!40101 SET NAMES utf8mb4 */; SELECT 'a*/b' /*!80000 , 1 */; /*!99999 ; */;",
            false,
        );
        assert_eq!(split.len(), 2);
    }

    #[test]
    fn split_statements_trigger_round1_edge_cases() {
        // 1. Unquoted keyword-colliding definer usernames (user, view, table, index, database, schema).
        for kw in ["user", "view", "table", "index", "database", "schema"] {
            let sql = format!(
                "CREATE DEFINER = {kw}@localhost TRIGGER bi_t BEFORE INSERT ON t FOR EACH ROW BEGIN SET @a = 1; SET @b = 2; END; SELECT 9;"
            );
            let parts = split_statements(&sql, false);
            assert_eq!(parts.len(), 2, "kw={kw}: {parts:?}");
            assert!(parts[1] == "SELECT 9", "kw={kw}: {parts:?}");
        }
        // Unquoted IPv4 host in definer.
        let ip_sql = "CREATE DEFINER = user@127.0.0.1 TRIGGER bi_t BEFORE INSERT ON t FOR EACH ROW BEGIN SET @a = 1; SET @b = 2; END; SELECT 1;";
        let parts = split_statements(ip_sql, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 1");

        // 2. Non-reserved `end` identifier inside compound trigger block.
        let end_sql = "CREATE TRIGGER bi_end BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.end = 1; SET @x = NEW.end; SET @y = end; END; SELECT 2;";
        let parts = split_statements(end_sql, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 2");

        // 3. FOLLOWS begin (both single-statement and compound block).
        let fb_single =
            "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW FOLLOWS begin SET @a = 1; SELECT 3;";
        let parts = split_statements(fb_single, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 3");
        let fb_comp = "CREATE TRIGGER t2 BEFORE INSERT ON t FOR EACH ROW FOLLOWS begin BEGIN SET @a = 1; SET @b = 2; END; SELECT 4;";
        let parts = split_statements(fb_comp, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 4");

        // 4. BEGIN WORK; / BEGIN TRANSACTION; inside compound trigger block must not push BlockKind::Begin.
        for kw in ["WORK", "TRANSACTION"] {
            let sql = format!(
                "CREATE TRIGGER t_tx BEFORE INSERT ON t FOR EACH ROW BEGIN BEGIN {kw}; SET @a = 1; END; SELECT 5;"
            );
            let parts = split_statements(&sql, false);
            assert_eq!(parts.len(), 2, "kw={kw}: {parts:?}");
            assert_eq!(parts[1], "SELECT 5");
        }

        // 5. Executable versioned comments wrapping CREATE / TRIGGER.
        let vc_sql = "/*!50003 CREATE */ /*!50003 TRIGGER t_vc BEFORE INSERT ON t FOR EACH ROW BEGIN SET @a = 1; SET @b = 2; END */; SELECT 6;";
        let parts = split_statements(vc_sql, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 6");
        let vc_whole = "/*!50003 CREATE TRIGGER t_vc2 BEFORE INSERT ON t FOR EACH ROW BEGIN SET @a = 1; SET @b = 2; END */; SELECT 7;";
        let parts = split_statements(vc_whole, false);
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!(parts[1], "SELECT 7");
    }
}
