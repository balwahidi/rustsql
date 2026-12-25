//! Reads the words of `AGAINST` with the grammar of InnoDB, for both modes, and with its errors.
//!
//! What InnoDB finds can depend on the order of the clauses: `+fox (lazy dog)` also gives rows
//! without `fox`, unlike `(lazy dog) +fox`. Here the order never matters, as the manual has it.

use super::{
    MAX_FULLTEXT_QUERY_BYTES, MAX_TOKEN_LEN, MIN_TOKEN_LEN, cap_query_str, is_stopword,
    tokenize_raw_words_as,
};
use crate::ast::FulltextMode;
use crate::collation::Collation;
use crate::error::{ErrorCategory, SqlError};

/// Deeper parentheses are an error in MySQL too.
const MAX_GROUP_DEPTH: usize = 32;

/// What `AGAINST` asks for. In natural language mode, every clause is optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FulltextQuery {
    pub mode: FulltextMode,
    pub clauses: Vec<BooleanClause>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BooleanTerm {
    Word {
        text: String,
        prefix: bool,
    },
    /// Without the words before the first one that is indexed.
    Phrase {
        raw_words: Vec<String>,
        index_terms: Vec<String>,
    },
    /// `"words"@n`: all indexed words within `n` words of a column, in any order.
    Near {
        index_terms: Vec<String>,
        within: usize,
    },
    /// `( ... )`. An empty one matches nothing.
    Group(Vec<BooleanClause>),
    /// `>term` and `<term`: the term with this added to its score.
    Ranked(Box<BooleanTerm>, i32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BooleanOp {
    Required,
    Prohibited,
    Optional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BooleanClause {
    pub op: BooleanOp,
    pub term: BooleanTerm,
}

impl FulltextQuery {
    pub fn parse(
        query: &str,
        mode: FulltextMode,
        word_collation: Option<Collation>,
    ) -> Result<Self, SqlError> {
        // MySQL reads up to the first zero byte.
        let query = query.split('\0').next().unwrap_or_default();
        let is_boolean = mode == FulltextMode::Boolean;
        let mut parser = Parser {
            tokens: Tokens {
                rest: cap_query_str(query),
                is_boolean,
            },
            next: Token::End,
            is_cut: query.len() > MAX_FULLTEXT_QUERY_BYTES,
            word_collation,
        };
        parser.advance();
        let mut clauses = parser.query()?;
        if is_boolean {
            clauses = without_repeats(clauses);
        }
        Ok(Self { mode, clauses })
    }
}

pub(super) fn is_indexed(word: &str) -> bool {
    (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&word.chars().count()) && !is_stopword(word)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'q> {
    End,
    Sign(char),
    /// Digits only, which `@` needs.
    Number(&'q str),
    Words(&'q str),
    /// What stands between two quotes.
    Quoted(&'q str),
}

impl Token<'_> {
    /// Its name in the messages of MySQL.
    fn name(self) -> String {
        match self {
            Self::End => "$end".to_owned(),
            Self::Sign(sign) => format!("'{sign}'"),
            Self::Number(_) => "FTS_NUMB".to_owned(),
            Self::Words(_) => "FTS_TERM".to_owned(),
            Self::Quoted(_) => "FTS_TEXT".to_owned(),
        }
    }

    fn unexpected(self, expected: &str) -> SqlError {
        let mut message = format!("syntax error, unexpected {}", self.name());
        if !expected.is_empty() {
            message.push_str(", expecting ");
            message.push_str(expected);
        }
        SqlError::new(ErrorCategory::Syntax, 1064, "42000", message, None)
    }
}

struct Tokens<'q> {
    rest: &'q str,
    is_boolean: bool,
}

impl<'q> Tokens<'q> {
    fn take(&mut self, bytes: usize) -> &'q str {
        let (taken, rest) = self.rest.split_at(bytes);
        self.rest = rest;
        taken
    }

    fn next(&mut self) -> Token<'q> {
        while let Some(first) = self.rest.chars().next() {
            let ends_words =
                |c: char| matches!(c, '"' | ' ' | '\n' | '%') || self.is_boolean && is_sign(c);
            let words = self.rest.find(ends_words).unwrap_or(self.rest.len());
            let is_blank = |c: char| matches!(c, ' ' | '\t');
            let blanks = self.rest.len() - self.rest.trim_start_matches(is_blank).len();
            if blanks > 0 && blanks >= words {
                self.take(blanks);
            } else if words > 0 && &self.rest[..words] != "*" {
                let words = self.take(words);
                return if words.bytes().all(|b| b.is_ascii_digit()) {
                    Token::Number(words)
                } else {
                    Token::Words(words)
                };
            } else if first == '*' || self.is_boolean && is_sign(first) {
                self.take(1);
                return Token::Sign(first);
            } else {
                self.take(1);
                // A quote that nothing closes in its line is passed over, and so is `%`.
                if first == '"'
                    && let Some(end) = self.rest.find(['"', '\n'])
                    && self.rest[end..].starts_with('"')
                {
                    let quoted = self.take(end);
                    self.take(1);
                    return Token::Quoted(quoted);
                }
            }
        }
        Token::End
    }
}

fn is_sign(c: char) -> bool {
    matches!(c, '*' | '(' | ')' | '+' | '-' | '<' | '>' | '~' | '@')
}

/// The clauses of an open parenthesis, with the sign in front of it.
struct Open {
    sign: Option<char>,
    clauses: Vec<BooleanClause>,
    is_empty: bool,
}

struct Parser<'q> {
    tokens: Tokens<'q>,
    next: Token<'q>,
    /// Only the start of the query is read, which can end anywhere.
    is_cut: bool,
    word_collation: Option<Collation>,
}

impl<'q> Parser<'q> {
    fn advance(&mut self) -> Token<'q> {
        std::mem::replace(&mut self.next, self.tokens.next())
    }

    /// Whether `sign` comes next, which is passed then.
    fn skip(&mut self, sign: char) -> bool {
        let is_next = self.next == Token::Sign(sign);
        if is_next {
            self.advance();
        }
        is_next
    }

    fn query(&mut self) -> Result<Vec<BooleanClause>, SqlError> {
        let mut clauses = Vec::new();
        let mut open: Vec<Open> = Vec::new();
        let mut is_too_deep = false;
        loop {
            let sign = match self.next {
                Token::Sign(sign @ ('+' | '-' | '<' | '>' | '~')) => {
                    self.advance();
                    Some(sign)
                }
                _ => None,
            };
            let mut is_query_empty = false;
            let (into, is_empty) = match open.last_mut() {
                Some(group) => (&mut group.clauses, &mut group.is_empty),
                None => (&mut clauses, &mut is_query_empty),
            };
            match self.next {
                Token::Sign('(') => {
                    self.advance();
                    is_too_deep |= open.len() == MAX_GROUP_DEPTH;
                    open.push(Open {
                        sign,
                        clauses: Vec::new(),
                        is_empty: true,
                    });
                }
                Token::Number(_) | Token::Words(_) | Token::Sign('*') => {
                    *is_empty = false;
                    for term in self.words()? {
                        add(into, sign, term);
                    }
                }
                Token::Quoted(text) => {
                    *is_empty = false;
                    self.advance();
                    let within = self.distance()?;
                    // `""` is no clause at all, and one without an indexed word matches nothing.
                    if !text.is_empty() {
                        add(into, sign, self.quoted(text, within));
                    }
                }
                Token::End if open.is_empty() && sign.is_none() || self.is_cut => {
                    // The rest of a query that is cut would close these.
                    while let Some(group) = open.pop().filter(|_| !is_too_deep) {
                        close(
                            group,
                            open.last_mut().map_or(&mut clauses, |g| &mut g.clauses),
                        );
                    }
                    break;
                }
                Token::Sign(')') if sign.is_none() && !open.is_empty() => {
                    self.advance();
                    let group = open.pop().expect("an open parenthesis");
                    let into = match open.last_mut() {
                        Some(outer) => {
                            outer.is_empty = false;
                            &mut outer.clauses
                        }
                        None => &mut clauses,
                    };
                    if !is_too_deep {
                        close(group, into);
                    }
                }
                token => {
                    let is_outside = open.is_empty() && sign.is_none();
                    return Err(token.unexpected(if is_outside { "$end" } else { "" }));
                }
            }
        }
        if is_too_deep {
            return Err(SqlError::new(
                ErrorCategory::Syntax,
                209,
                "HY000",
                "Too many nested sub-expressions in a full-text search",
                None,
            ));
        }
        Ok(clauses)
    }

    /// `[*...] text [*]`. The text is cut into words where a document would be. Of the words after
    /// the first one, those that are too short to be indexed do not count, and the star belongs to
    /// the last word that does.
    fn words(&mut self) -> Result<Vec<BooleanTerm>, SqlError> {
        while self.skip('*') {}
        let text = match self.advance() {
            Token::Number(text) | Token::Words(text) => text,
            Token::End if self.is_cut => "",
            token => return Err(token.unexpected("FTS_TERM or FTS_NUMB or '*'")),
        };
        let mut words = Vec::new();
        for word in tokenize_raw_words_as(text, self.word_collation) {
            let chars = word.chars().count();
            if chars <= MAX_TOKEN_LEN && (words.is_empty() || chars >= MIN_TOKEN_LEN) {
                words.push(word);
            }
        }
        let last = words.len().saturating_sub(1);
        let is_prefix = self.skip('*');
        let term = |(at, text)| BooleanTerm::Word {
            text,
            prefix: is_prefix && at == last,
        };
        Ok(words.into_iter().enumerate().map(term).collect())
    }

    /// `@number` after a quoted text, where 0 stands for none.
    fn distance(&mut self) -> Result<Option<usize>, SqlError> {
        if !self.skip('@') {
            return Ok(None);
        }
        match self.advance() {
            Token::Number(digits) => {
                let distance = digits.parse().unwrap_or(usize::MAX);
                Ok((distance > 0).then_some(distance))
            }
            Token::End if self.is_cut => Ok(None),
            token => Err(token.unexpected("FTS_NUMB")),
        }
    }

    fn quoted(&self, text: &str, within: Option<usize>) -> BooleanTerm {
        let mut raw_words = tokenize_raw_words_as(text, self.word_collation);
        let first = raw_words.iter().position(|word| is_indexed(word));
        raw_words.drain(..first.unwrap_or(raw_words.len()));
        let index_terms = raw_words.iter().filter(|word| is_indexed(word));
        let index_terms = index_terms.cloned().collect();
        match within {
            Some(within) => BooleanTerm::Near {
                index_terms,
                within,
            },
            None => BooleanTerm::Phrase {
                raw_words,
                index_terms,
            },
        }
    }
}

/// Adds the clause that `term` makes with the `sign` in front of it.
fn add(clauses: &mut Vec<BooleanClause>, sign: Option<char>, term: BooleanTerm) {
    let (op, term) = match sign {
        Some('+') => (BooleanOp::Required, term),
        Some('-') => (BooleanOp::Prohibited, term),
        Some('>') => (BooleanOp::Optional, BooleanTerm::Ranked(Box::new(term), 1)),
        Some('<') => (BooleanOp::Optional, BooleanTerm::Ranked(Box::new(term), -1)),
        // It neither finds a document nor adds to the score of one.
        Some('~') => return,
        _ => (BooleanOp::Optional, term),
    };
    clauses.push(BooleanClause { op, term });
}

fn close(group: Open, into: &mut Vec<BooleanClause>) {
    // `()` is no clause at all.
    if !group.is_empty {
        let clauses = without_repeats(group.clauses);
        add(into, group.sign, BooleanTerm::Group(clauses));
    }
}

/// Leaves out clauses that stand there twice, and optional ones that are also required, so that
/// `+word +word` and `+word word` have the score of `+word`.
fn without_repeats(clauses: Vec<BooleanClause>) -> Vec<BooleanClause> {
    let required: Vec<BooleanTerm> = clauses
        .iter()
        .filter(|clause| clause.op == BooleanOp::Required)
        .map(|clause| clause.term.clone())
        .collect();
    let mut out: Vec<BooleanClause> = Vec::with_capacity(clauses.len());
    for clause in clauses {
        let is_required = clause.op == BooleanOp::Optional && required.contains(&clause.term);
        if !is_required && !out.contains(&clause) {
            out.push(clause);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(query: &str) -> Vec<BooleanClause> {
        let query = FulltextQuery::parse(query, FulltextMode::Boolean, None).expect(query);
        query.clauses
    }

    fn message(query: &str, mode: FulltextMode) -> (u16, String) {
        let err = FulltextQuery::parse(query, mode, None).expect_err(query);
        (err.errno, err.message)
    }

    fn word(op: BooleanOp, text: &str, prefix: bool) -> BooleanClause {
        BooleanClause {
            op,
            term: BooleanTerm::Word {
                text: text.to_owned(),
                prefix,
            },
        }
    }

    #[test]
    fn signs_words_and_phrases() {
        let phrase = |raw_words: &[&str], index_terms: &[&str]| BooleanTerm::Phrase {
            raw_words: raw_words.iter().map(|&w| w.to_owned()).collect(),
            index_terms: index_terms.iter().map(|&w| w.to_owned()).collect(),
        };
        assert_eq!(
            parse("-fast +rust + \"a storage of engines\" a* ru*"),
            [
                word(BooleanOp::Prohibited, "fast", false),
                word(BooleanOp::Required, "rust", false),
                BooleanClause {
                    op: BooleanOp::Required,
                    term: phrase(&["storage", "of", "engines"], &["storage", "engines"]),
                },
                word(BooleanOp::Optional, "a", true),
                word(BooleanOp::Optional, "ru", true),
            ]
        );
        assert_eq!(parse("+rust \"unclosed phrase").len(), 3);
        assert_eq!(parse("\"unclosed").len(), 1);
        assert_eq!(parse("+rust +rust rust"), parse("+rust"));
        // The second word is too short, and the star belongs to the first.
        assert_eq!(parse("+one.b*"), [word(BooleanOp::Required, "one", true)]);
        assert_eq!(parse("+one.b.two"), parse("+one +two"));
    }

    #[test]
    fn errors_have_the_text_of_mysql() {
        for (query, expected) in [
            ("++rust", "syntax error, unexpected '+'"),
            ("+-fast", "syntax error, unexpected '-'"),
            ("rust +", "syntax error, unexpected $end"),
            ("(rust", "syntax error, unexpected $end"),
            ("rust)", "syntax error, unexpected ')', expecting $end"),
            ("rust@2", "syntax error, unexpected '@', expecting $end"),
            ("(rust@2)", "syntax error, unexpected '@'"),
            (
                "\"a b\"@x",
                "syntax error, unexpected FTS_TERM, expecting FTS_NUMB",
            ),
            (
                "*\"a\"",
                "syntax error, unexpected FTS_TEXT, expecting FTS_TERM or FTS_NUMB or '*'",
            ),
        ] {
            let found = message(query, FulltextMode::Boolean);
            assert_eq!(found, (1064, expected.to_owned()), "{query}");
        }
        let deep = |depth: usize| format!("{}rust{}", "(".repeat(depth), ")".repeat(depth));
        assert_eq!(parse(&deep(32)).len(), 1);
        assert_eq!(message(&deep(33), FulltextMode::Boolean).0, 209);
        assert_eq!(message(&deep(2000), FulltextMode::Boolean).0, 209);
        // Signs mean nothing in natural language mode, but for a star that stands alone.
        let natural = FulltextMode::NaturalLanguage;
        assert!(FulltextQuery::parse("++rust) (@", natural, None).is_ok());
        assert_eq!(message("rust * *", natural).0, 1064);
    }

    #[test]
    fn a_long_query_is_cut_without_an_error() {
        assert_eq!(parse(&"rusting ".repeat(2000)).len(), 1);
        for query in [
            format!("+({})", "rust ".repeat(2000)),
            format!("\"a b\"{}@2", " ".repeat(MAX_FULLTEXT_QUERY_BYTES)),
            format!("+rust {}", "+a ".repeat(2000)),
            format!("+rust {}", "é* ".repeat(2000)),
        ] {
            parse(&query);
        }
        for length in 4090..4100 {
            parse(&format!("{}+(\"rust\"@3 *rust* )", " ".repeat(length)));
        }
        assert_eq!(message(&"(".repeat(5000), FulltextMode::Boolean).0, 209);
    }
}
