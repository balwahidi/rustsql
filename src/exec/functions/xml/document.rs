//! The XML documents that `ExtractValue` and `UpdateXML` read, with the parser of MySQL: it accepts
//! more than XML does, and knows no entities.

/// MySQL reads no deeper document.
const MAX_LEVEL: u32 = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Tag,
    Attribute,
    Text,
}

/// A node of a document; `start..end` is its name, or its text.
#[derive(Debug)]
pub(super) struct Node {
    pub kind: Kind,
    pub level: u32,
    pub parent: usize,
    pub start: usize,
    pub end: usize,
    /// Where its closing tag or value ends, without the `>` of a tag.
    pub close: usize,
}

/// A document: its nodes in the order in which they begin. The first is the root, which is the
/// parent of itself.
pub(super) struct Document<'t> {
    pub text: &'t [u8],
    pub nodes: Vec<Node>,
}

impl<'t> Document<'t> {
    /// Fails with the message of MySQL's warning.
    pub(super) fn parse(text: &'t [u8]) -> Result<Self, String> {
        let mut parser = Parser {
            text,
            at: 0,
            nodes: vec![Node {
                kind: Kind::Tag,
                level: 0,
                parent: 0,
                start: 0,
                end: 0,
                close: text.len(),
            }],
            open: Vec::new(),
        };
        match parser.run() {
            Ok(()) => Ok(Self {
                text,
                nodes: parser.nodes,
            }),
            Err(error) => {
                let read = &text[..parser.at];
                let line = read.iter().filter(|&&b| b == b'\n').count() + 1;
                // The line feed counts as the first character of a line.
                let start = read.iter().rposition(|&b| b == b'\n').unwrap_or(0);
                let position = parser.at - start + 1;
                Err(format!(
                    "parse error at line {line} pos {position}: {error}"
                ))
            }
        }
    }

    /// The nodes below `node`, whatever their kind.
    pub(super) fn below(&self, node: usize) -> impl Iterator<Item = (usize, &Node)> {
        let level = self.nodes[node].level;
        self.nodes
            .iter()
            .enumerate()
            .skip(node + 1)
            .take_while(move |(_, n)| n.level > level)
    }

    /// The texts that are directly in `node`.
    pub(super) fn texts(&self, node: usize) -> impl Iterator<Item = (usize, &'t [u8])> {
        let text = self.text;
        self.below(node)
            .filter(move |(_, n)| n.parent == node && n.kind == Kind::Text)
            .map(move |(i, n)| (i, &text[n.start..n.end]))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    End,
    String,
    Name,
    CData,
    Comment,
    /// One of `? = / < > !`.
    Sign(u8),
    Unknown,
}

impl std::fmt::Display for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::End => f.write_str("END-OF-INPUT"),
            Self::String => f.write_str("STRING"),
            Self::Name => f.write_str("IDENT"),
            Self::CData => f.write_str("CDATA"),
            Self::Comment => f.write_str("COMMENT"),
            Self::Sign(sign) => write!(f, "'{}'", char::from(*sign)),
            Self::Unknown => f.write_str("unknown token"),
        }
    }
}

struct Parser<'t> {
    text: &'t [u8],
    at: usize,
    nodes: Vec<Node>,
    /// The nodes that have not ended.
    open: Vec<usize>,
}

fn starts_name(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || matches!(byte, b'_' | b':') || !byte.is_ascii()
}

fn continues_name(byte: u8) -> bool {
    starts_name(byte) || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
}

impl Parser<'_> {
    fn rest(&self) -> &[u8] {
        &self.text[self.at..]
    }

    fn skip_while(&mut self, test: impl Fn(u8) -> bool) {
        let rest = self.rest();
        self.at += rest.iter().position(|&b| !test(b)).unwrap_or(rest.len());
    }

    /// Moves behind `end`, or behind everything.
    fn skip_past(&mut self, end: &[u8]) -> bool {
        let found = self.rest().windows(end.len()).position(|w| w == end);
        self.at = found.map_or(self.text.len(), |at| self.at + at + end.len());
        found.is_some()
    }

    /// The next token and where it is.
    fn scan(&mut self) -> (Token, usize, usize) {
        self.skip_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
        let start = self.at;
        let rest = self.rest();
        let Some(&first) = rest.first() else {
            return (Token::End, start, start);
        };
        if rest.starts_with(b"<!--") {
            self.skip_past(b"-->");
            return (Token::Comment, start, self.at);
        }
        if rest.starts_with(b"<![CDATA[") {
            self.at += 9;
            return if self.skip_past(b"]]>") {
                (Token::CData, start + 9, self.at - 3)
            } else {
                // MySQL has no text then, and goes on after it.
                self.at = self.at.saturating_sub(2).max(start + 9);
                (Token::CData, start, start)
            };
        }
        match first {
            b'?' | b'=' | b'/' | b'<' | b'>' | b'!' => {
                self.at += 1;
                (Token::Sign(first), start, self.at)
            }
            b'"' | b'\'' => {
                self.at += 1;
                self.skip_while(|b| b != first);
                let end = self.at;
                self.at = (end + 1).min(self.text.len());
                (Token::String, start + 1, end)
            }
            _ if starts_name(first) => {
                self.skip_while(continues_name);
                (Token::Name, start, self.at)
            }
            _ => (Token::Unknown, start, start),
        }
    }

    fn push(&mut self, kind: Kind, start: usize, end: usize) {
        self.nodes.push(Node {
            kind,
            level: self.open.len() as u32 + 1,
            parent: self.open.last().copied().unwrap_or(0),
            start,
            end,
            close: end,
        });
    }

    fn enter(&mut self, kind: Kind, start: usize, end: usize) -> Result<(), String> {
        if self.open.len() as u32 + 1 >= MAX_LEVEL {
            return Err(String::new());
        }
        self.push(kind, start, end);
        self.open.push(self.nodes.len() - 1);
        Ok(())
    }

    /// Ends the last open node. `name` is what its closing tag says, of which MySQL compares only the
    /// length.
    fn leave(&mut self, name: Option<(usize, usize)>) -> Result<(), String> {
        let open = self.open.last().copied();
        if let Some((start, end)) = name {
            // The message has at most 31 bytes of a name.
            let shown = |start: usize, end: usize| {
                let name = String::from_utf8_lossy(&self.text[start..end.min(start + 31)]);
                name.replace(char::REPLACEMENT_CHARACTER, "?")
            };
            match open.map(|i| &self.nodes[i]) {
                Some(node) if node.end - node.start != end - start => {
                    return Err(format!(
                        "'</{}>' unexpected ('</{}>' wanted)",
                        shown(start, end),
                        // MySQL looks for the `/` before the name, which the outermost have not.
                        shown(node.start + usize::from(self.open.len() == 1), node.end)
                    ));
                }
                None => {
                    return Err(format!(
                        "'</{}>' unexpected (END-OF-INPUT wanted)",
                        shown(start, end)
                    ));
                }
                Some(_) => {}
            }
        }
        if let Some(open) = open {
            self.nodes[open].close = self.at;
            self.open.pop();
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), String> {
        while self.at < self.text.len() {
            if self.text[self.at] != b'<' {
                let start = self.at;
                self.skip_while(|b| b != b'<');
                self.push(Kind::Text, start, self.at);
                continue;
            }
            match self.scan() {
                (Token::Comment, ..) => {}
                (Token::CData, start, end) => self.push(Kind::Text, start, end),
                _ => self.tag()?,
            }
        }
        if self.open.is_empty() {
            Ok(())
        } else {
            Err("unexpected END-OF-INPUT".to_owned())
        }
    }

    /// Reads a tag after its `<`.
    fn tag(&mut self) -> Result<(), String> {
        let mut token = self.scan();
        if token.0 == Token::Sign(b'/') {
            let (name, start, end) = self.scan();
            if name != Token::Name {
                return Err(format!("{name} unexpected (ident wanted)"));
            }
            self.leave(Some((start, end)))?;
            token = self.scan();
            return expect_close(token.0);
        }
        let mark = match token.0 {
            Token::Sign(mark @ (b'!' | b'?')) => {
                token = self.scan();
                Some(mark)
            }
            _ => None,
        };
        let (Token::Name, start, end) = token else {
            return Err(format!("{} unexpected (ident or '/' wanted)", token.0));
        };
        self.enter(Kind::Tag, start, end)?;
        let mut last = self.attributes(mark == Some(b'!'))?;
        if last == Token::Sign(b'/') {
            self.leave(None)?;
            last = self.scan().0;
        }
        match mark {
            Some(b'?') => {
                if last != Token::Sign(b'?') {
                    return Err(format!("{last} unexpected ('?' wanted)"));
                }
                self.leave(None)?;
                last = self.scan().0;
            }
            Some(_) => self.leave(None)?,
            None => {}
        }
        expect_close(last)
    }

    /// Reads the attributes of a tag and gives the token after them.
    fn attributes(&mut self, declaration: bool) -> Result<Token, String> {
        loop {
            let (token, start, end) = self.scan();
            if !(token == Token::Name || token == Token::String && declaration) {
                return Ok(token);
            }
            match self.scan().0 {
                Token::Sign(b'=') => {
                    let (value, from, to) = self.scan();
                    if !matches!(value, Token::Name | Token::String) {
                        return Err(format!("{value} unexpected (ident or string wanted)"));
                    }
                    self.enter(Kind::Attribute, start, end)?;
                    self.push(Kind::Text, from, to);
                    self.leave(None)?;
                }
                // As in MySQL, only every second name without a value is an attribute.
                Token::Name => {
                    self.enter(Kind::Attribute, start, end)?;
                    self.leave(None)?;
                }
                Token::String if declaration => {}
                other => return Ok(other),
            }
        }
    }
}

fn expect_close(token: Token) -> Result<(), String> {
    if token == Token::Sign(b'>') {
        Ok(())
    } else {
        Err(format!("{token} unexpected ('>' wanted)"))
    }
}
