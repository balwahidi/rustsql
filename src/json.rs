//! Pure-Rust, zero-dependency RFC 8259 JSON parser, MySQL 8.4 canonical serializer,
//! total-order comparator, JSONPath engine, and JSON SQL function helpers.

mod text_path;
pub use self::text_path::{cached_json_path, text_at_path, texts_at_path};

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use crate::error::{ErrorCategory, Span, SqlError};
use crate::types::{DecimalVal, format_f64, normalize_f64};

/// Maximum nesting depth permitted for JSON documents (matching MySQL 8.4's limit of 100).
pub const MAX_JSON_DEPTH: usize = 100;

/// Maximum evaluation steps of a JSONPath evaluation call with a `**` (`SEC_0003`).
pub const MAX_PATH_EVAL_STEPS: usize = 65_536;

/// The same without a `**`, where no value is visited twice for a leg. An array can be long.
const MAX_PLAIN_PATH_STEPS: usize = 1 << 28;

/// MySQL 8.4 JSON object key ordered first by UTF-8 byte length, then lexicographically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonKey(pub String);

impl JsonKey {
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialOrd for JsonKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JsonKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.as_bytes().cmp(other.0.as_bytes()))
    }
}

/// Parsed JSON value preserving exact MySQL 8.4 scalar distinctions (`INTEGER`,
/// `UNSIGNED INTEGER`, `DOUBLE`, `DECIMAL`, `BOOLEAN`, `STRING`, `NULL`, `ARRAY`, `OBJECT`).
#[derive(Debug, Clone)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Double(f64),
    Decimal(DecimalVal),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<JsonKey, JsonValue>),
}

impl PartialEq for JsonValue {
    fn eq(&self, other: &Self) -> bool {
        json_compare(self, other) == Ordering::Equal
    }
}

impl Eq for JsonValue {}

impl PartialOrd for JsonValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JsonValue {
    fn cmp(&self, other: &Self) -> Ordering {
        json_compare(self, other)
    }
}

impl JsonValue {
    /// Returns the MySQL 8.4 `JSON_TYPE()` uppercase type name.
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "NULL",
            Self::Bool(_) => "BOOLEAN",
            Self::Int(_) => "INTEGER",
            Self::UInt(_) => "UNSIGNED INTEGER",
            Self::Double(_) => "DOUBLE",
            Self::Decimal(_) => "DECIMAL",
            Self::String(_) => "STRING",
            Self::Array(_) => "ARRAY",
            Self::Object(_) => "OBJECT",
        }
    }

    /// Serializes this value into MySQL 8.4 canonical JSON text (`{"a": 1, "b": [2, 3]}`).
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::UInt(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Double(f) => {
                let s = format_f64(*f);
                out.push_str(&s);
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    out.push_str(".0");
                }
            }
            Self::Decimal(d) => {
                let _ = write!(out, "{d}");
            }
            Self::String(s) => write_json_escaped_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write_json_escaped_str(out, k.as_str());
                    out.push_str(": ");
                    v.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

/// Writes a JSON string literal with standard RFC 8259 / MySQL 8.4 escaping.
pub fn write_json_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ============================================================================
// Strict RFC 8259 Parser
// ============================================================================

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    reject_duplicates: bool,
    /// Whether [`JsonValue::to_canonical_string`] wrote the text.
    written: bool,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            reject_duplicates: false,
            written: false,
        }
    }

    fn err(&self, detail: &str, span: Option<Span>) -> SqlError {
        SqlError::invalid_json_text(
            format!(
                "Invalid JSON text: \"{detail}\" at position {} in value",
                self.pos
            ),
            span,
        )
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize, span: Option<Span>) -> Result<JsonValue, SqlError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("The document is empty.", span));
        };
        match b {
            b'n' => self.parse_null(span),
            b't' => self.parse_true(span),
            b'f' => self.parse_false(span),
            b'"' => self.parse_string(span).map(JsonValue::String),
            // MySQL 8.4 allows 100 arrays/objects inside each other; an empty one counts.
            b'[' | b'{' if depth >= MAX_JSON_DEPTH => Err(SqlError::new(
                ErrorCategory::TypeError,
                3157,
                "22032",
                "The JSON document exceeds the maximum depth.",
                span,
            )),
            b'[' => self.parse_array(depth + 1, span),
            b'{' => self.parse_object(depth + 1, span),
            b'-' | b'0'..=b'9' => self.parse_number(span),
            _ => Err(self.err("Invalid value.", span)),
        }
    }

    fn parse_null(&mut self, span: Option<Span>) -> Result<JsonValue, SqlError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(self.err("Invalid value.", span))
        }
    }

    fn parse_true(&mut self, span: Option<Span>) -> Result<JsonValue, SqlError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else {
            Err(self.err("Invalid value.", span))
        }
    }

    fn parse_false(&mut self, span: Option<Span>) -> Result<JsonValue, SqlError> {
        if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err(self.err("Invalid value.", span))
        }
    }

    fn parse_hex4(&mut self, span: Option<Span>) -> Result<u16, SqlError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("Incorrect hex digit after \\u escape in string.", span));
        };
        let mut val = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(self.err("Incorrect hex digit after \\u escape in string.", span));
                }
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self, span: Option<Span>) -> Result<String, SqlError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("Invalid escape character in string.", span));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4(span)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(
                                        self.err("The surrogate pair in string is invalid.", span)
                                    );
                                }
                                self.pos += 2;
                                let low = self.parse_hex4(span)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(
                                        self.err("The surrogate pair in string is invalid.", span)
                                    );
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    self.err("Invalid unicode scalar in string.", span)
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(
                                    self.err("The surrogate pair in string is invalid.", span)
                                );
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    self.err("Invalid unicode scalar in string.", span)
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("Invalid escape character in string.", span)),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err("Invalid encoding in string.", span));
                }
                _ => {
                    // Everything up to the next character that means something else.
                    let rest = &self.bytes[self.pos..];
                    let len = rest
                        .iter()
                        .position(|&b| matches!(b, b'"' | b'\\' | 0x00..=0x1F))
                        .unwrap_or(rest.len());
                    out.push_str(&self.src[self.pos..self.pos + len]);
                    self.pos += len;
                }
            }
        }
        Err(self.err("Missing a closing quotation mark in string.", span))
    }

    fn parse_number(&mut self, span: Option<Span>) -> Result<JsonValue, SqlError> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    return Err(self.err("Invalid number.", span));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("Invalid number.", span)),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(self.err("Invalid number.", span));
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|c| c.is_ascii_digit()) {
                return Err(self.err("Invalid number.", span));
            }
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }

        let raw = &self.src[start..self.pos];
        if !is_float {
            if let Ok(v) = raw.parse::<i64>() {
                return Ok(JsonValue::Int(v));
            }
            if !neg && let Ok(v) = raw.parse::<u64>() {
                return Ok(JsonValue::UInt(v));
            }
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| self.err("Number too big.", span))?;
        if !f.is_finite() {
            return Err(self.err("Number too big.", span));
        }
        if self.written
            && !raw.contains(['e', 'E'])
            && was_decimal(raw, f)
            && let Ok(d) = DecimalVal::parse_str(raw)
        {
            return Ok(JsonValue::Decimal(d));
        }
        Ok(JsonValue::Double(normalize_f64(f)))
    }

    fn parse_array(&mut self, depth: usize, span: Option<Span>) -> Result<JsonValue, SqlError> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth, span)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("Missing a comma or ']' after an array element.", span)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize, span: Option<Span>) -> Result<JsonValue, SqlError> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("Missing a name for object member.", span));
            }
            let key = self.parse_string(span)?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("Missing a colon after a name of object member.", span));
            }
            self.pos += 1;
            let val = self.parse_value(depth, span)?;
            let jk = JsonKey(key);
            if self.reject_duplicates && map.contains_key(&jk) {
                return Err(self.err("Duplicate object key.", span));
            }
            // MySQL 8.4 keeps the last value for duplicate object keys.
            map.insert(jk, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(self.err("Missing a comma or '}' after an object member.", span));
                }
            }
        }
    }
}

fn parse_json_inner(
    raw: &str,
    span: Option<Span>,
    reject_duplicates: bool,
    written: bool,
) -> Result<JsonValue, SqlError> {
    let mut parser = JsonParser {
        src: raw,
        bytes: raw.as_bytes(),
        pos: 0,
        reject_duplicates,
        written,
    };
    let val = parser.parse_value(0, span)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err(
            "The document root must not be followed by other values.",
            span,
        ));
    }
    Ok(val)
}

/// Strictly parses RFC 8259 JSON text, rejecting trailing characters and excess depth.
pub fn parse_json(raw: &str, span: Option<Span>) -> Result<JsonValue, SqlError> {
    parse_json_inner(raw, span, false, false)
}

/// Reads the text of a value of type `JSON`. In text that was written for a document, a number that
/// is not written like a `DOUBLE` is a `DECIMAL`: `1.50`, or one with more digits than a `DOUBLE`
/// has. A `DECIMAL` that a `DOUBLE` would be written like is read as one.
pub fn parse_document(text: &str, span: Option<Span>) -> Result<JsonValue, SqlError> {
    parse_json_inner(text, span, false, true)
}

/// Whether the number `raw` without an exponent, which is `f` as a `DOUBLE`, was a `DECIMAL`.
fn was_decimal(raw: &str, f: f64) -> bool {
    let digits = raw
        .trim_start_matches(['-', '0', '.'])
        .bytes()
        .filter(u8::is_ascii_digit)
        .count();
    if digits <= 15 {
        return raw.ends_with('0') && !raw.ends_with(".0");
    }
    JsonValue::Double(f).to_canonical_string() != raw
}

/// Strictly parses RFC 8259 JSON text while rejecting duplicate keys in every object.
pub fn parse_json_no_duplicates(raw: &str) -> Result<JsonValue, String> {
    parse_json_inner(raw, None, true, false).map_err(|e| e.message)
}

/// Parses a single JSON string literal (starting and ending with `"`), returning the unescaped string.
pub fn parse_json_string_literal(raw: &str, span: Option<Span>) -> Result<String, SqlError> {
    let mut parser = JsonParser::new(raw);
    if parser.peek() != Some(b'"') {
        return Err(parser.err("Expected quoted JSON string.", span));
    }
    let s = parser.parse_string(span)?;
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("Trailing characters after JSON string.", span));
    }
    Ok(s)
}

/// Parses and returns the canonical MySQL 8.4 serialized JSON text.
pub fn parse_and_canonicalize(raw: &str, span: Option<Span>) -> Result<String, SqlError> {
    let val = parse_json(raw, span)?;
    Ok(val.to_canonical_string())
}

// ============================================================================
// MySQL 8.4 Total-Order JSON Comparison
// ============================================================================

/// Numeric comparison across `Int`, `UInt`, `Double`, and `Decimal`.
fn json_number_as_f64(v: &JsonValue) -> f64 {
    match *v {
        JsonValue::Int(n) => n as f64,
        JsonValue::UInt(n) => n as f64,
        JsonValue::Double(f) => normalize_f64(f),
        JsonValue::Decimal(d) => d.to_f64(),
        _ => unreachable!(),
    }
}

fn json_compare_numbers(a: &JsonValue, b: &JsonValue) -> Ordering {
    match (a, b) {
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::UInt(x), JsonValue::UInt(y)) => x.cmp(y),
        (JsonValue::Int(x), JsonValue::UInt(y)) => {
            if *x < 0 {
                Ordering::Less
            } else {
                (*x as u64).cmp(y)
            }
        }
        (JsonValue::UInt(x), JsonValue::Int(y)) => {
            if *y < 0 {
                Ordering::Greater
            } else {
                x.cmp(&(*y as u64))
            }
        }
        (JsonValue::Decimal(x), JsonValue::Decimal(y)) => x.cmp_numeric(*y),
        (JsonValue::Decimal(x), JsonValue::Int(y)) => {
            x.cmp_numeric(DecimalVal::from_i128(i128::from(*y)))
        }
        (JsonValue::Int(x), JsonValue::Decimal(y)) => {
            DecimalVal::from_i128(i128::from(*x)).cmp_numeric(*y)
        }
        (JsonValue::Decimal(x), JsonValue::UInt(y)) => {
            x.cmp_numeric(DecimalVal::from_i128(i128::from(*y)))
        }
        (JsonValue::UInt(x), JsonValue::Decimal(y)) => {
            DecimalVal::from_i128(i128::from(*x)).cmp_numeric(*y)
        }
        (JsonValue::Int(i), JsonValue::Double(f)) => cmp_i64_f64(*i, *f),
        (JsonValue::Double(f), JsonValue::Int(i)) => cmp_i64_f64(*i, *f).reverse(),
        (JsonValue::UInt(u), JsonValue::Double(f)) => cmp_u64_f64(*u, *f),
        (JsonValue::Double(f), JsonValue::UInt(u)) => cmp_u64_f64(*u, *f).reverse(),
        _ => json_number_as_f64(a).total_cmp(&json_number_as_f64(b)),
    }
}

fn cmp_i64_f64(i: i64, f: f64) -> Ordering {
    let f = normalize_f64(f);
    if f.is_nan() {
        return Ordering::Less;
    }
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if f >= TWO_POW_63 {
        return Ordering::Less;
    }
    if f < -TWO_POW_63 {
        return Ordering::Greater;
    }
    let trunc = f.trunc();
    let fi = trunc as i64;
    match i.cmp(&fi) {
        Ordering::Equal => {
            let frac = f - trunc;
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

fn cmp_u64_f64(u: u64, f: f64) -> Ordering {
    let f = normalize_f64(f);
    if f.is_nan() {
        return Ordering::Less;
    }
    if f < 0.0 {
        return Ordering::Greater;
    }
    const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
    if f >= TWO_POW_64 {
        return Ordering::Less;
    }
    let trunc = f.trunc();
    let fu = trunc as u64;
    match u.cmp(&fu) {
        Ordering::Equal => {
            let frac = f - trunc;
            if frac > 0.0 {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

/// MySQL 8.4 JSON type precedence (ascending):
/// `NULL < NUMBER < STRING < OBJECT < ARRAY < BOOLEAN`.
#[inline]
const fn json_type_rank(v: &JsonValue) -> u8 {
    match v {
        JsonValue::Null => 0,
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Double(_) | JsonValue::Decimal(_) => 1,
        JsonValue::String(_) => 2,
        JsonValue::Object(_) => 3,
        JsonValue::Array(_) => 4,
        JsonValue::Bool(_) => 5,
    }
}

/// Compares two `JsonValue`s using MySQL 8.4 JSON ordering semantics.
pub fn json_compare(a: &JsonValue, b: &JsonValue) -> Ordering {
    let ra = json_type_rank(a);
    let rb = json_type_rank(b);
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => Ordering::Equal,
        (
            JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Double(_) | JsonValue::Decimal(_),
            JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Double(_) | JsonValue::Decimal(_),
        ) => json_compare_numbers(a, b),
        (JsonValue::String(x), JsonValue::String(y)) => x.as_bytes().cmp(y.as_bytes()),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            for (x, y) in xs.iter().zip(ys.iter()) {
                let ord = json_compare(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            xs.len().cmp(&ys.len())
        }
        (JsonValue::Object(xm), JsonValue::Object(ym)) => {
            let len_ord = xm.len().cmp(&ym.len());
            if len_ord != Ordering::Equal {
                return len_ord;
            }
            for ((xk, xv), (yk, yv)) in xm.iter().zip(ym.iter()) {
                let k_ord = xk.cmp(yk);
                if k_ord != Ordering::Equal {
                    return k_ord;
                }
                let v_ord = json_compare(xv, yv);
                if v_ord != Ordering::Equal {
                    return v_ord;
                }
            }
            Ordering::Equal
        }
        _ => Ordering::Equal,
    }
}

/// Compares two canonical JSON strings using MySQL 8.4 JSON ordering semantics.
pub fn json_compare_str(a: &str, b: &str) -> Ordering {
    match (parse_document(a, None), parse_document(b, None)) {
        (Ok(va), Ok(vb)) => json_compare(&va, &vb),
        _ => a.cmp(b),
    }
}

/// Compares two UTF-8 JSON byte slices using MySQL 8.4 JSON ordering semantics.
pub fn json_compare_bytes(a: &[u8], b: &[u8]) -> Ordering {
    match (std::str::from_utf8(a), std::str::from_utf8(b)) {
        (Ok(sa), Ok(sb)) => json_compare_str(sa, sb),
        _ => a.cmp(b),
    }
}

// ============================================================================
// MySQL 8.4 JSONPath Engine (`$.a.b[0]`, `$.*`, `$[last]`, `$[0 to 2]`, `$**.x`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArrayIndex {
    FromStart(usize),
    FromLast(usize), // `last` => FromLast(0), `last - k` => FromLast(k)
}

impl ArrayIndex {
    fn resolve(&self, len: usize) -> Option<usize> {
        match *self {
            Self::FromStart(idx) => Some(idx),
            Self::FromLast(offset) => len.checked_sub(1)?.checked_sub(offset),
        }
    }

    fn resolve_in_bounds(&self, len: usize) -> Option<usize> {
        let idx = self.resolve(len)?;
        (idx < len).then_some(idx)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathLeg {
    Member(JsonKey),
    MemberWildcard,
    ArrayIndex(ArrayIndex),
    ArrayRange(ArrayIndex, ArrayIndex),
    ArrayWildcard,
    DoubleAsterisk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonPath {
    pub legs: Vec<PathLeg>,
    pub has_wildcard_or_range: bool,
}

struct PathParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> PathParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, span: Option<Span>) -> SqlError {
        SqlError::invalid_json_path(
            format!(
                "Invalid JSON path expression. The error is around character position {}.",
                self.pos + 1
            ),
            span,
        )
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_array_index(&mut self, span: Option<Span>) -> Result<ArrayIndex, SqlError> {
        self.skip_ws();
        if self
            .bytes
            .get(self.pos..self.pos + 4)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"last"))
            && !self
                .bytes
                .get(self.pos + 4)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            self.pos += 4;
            self.skip_ws();
            if self.peek() == Some(b'-') {
                self.pos += 1;
                self.skip_ws();
                let n = self.parse_usize(span)?;
                return Ok(ArrayIndex::FromLast(n));
            }
            return Ok(ArrayIndex::FromLast(0));
        }
        let n = self.parse_usize(span)?;
        Ok(ArrayIndex::FromStart(n))
    }

    fn parse_usize(&mut self, span: Option<Span>) -> Result<usize, SqlError> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err(span));
        }
        self.src[start..self.pos]
            .parse::<usize>()
            .map_err(|_| self.err(span))
    }

    fn parse_quoted_member(&mut self, span: Option<Span>) -> Result<String, SqlError> {
        let mut jp = JsonParser {
            src: self.src,
            bytes: self.bytes,
            pos: self.pos,
            reject_duplicates: false,
            written: false,
        };
        let s = jp.parse_string(span).map_err(|_| self.err(span))?;
        self.pos = jp.pos;
        Ok(s)
    }

    fn parse_unquoted_member(&mut self, span: Option<Span>) -> Result<String, SqlError> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err(self.err(span));
        };
        if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$' || first >= 0x80) {
            return Err(self.err(span));
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80 {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse(&mut self, span: Option<Span>) -> Result<JsonPath, SqlError> {
        self.skip_ws();
        if self.peek() != Some(b'$') {
            return Err(self.err(span));
        }
        self.pos += 1;
        let mut legs = Vec::new();
        let mut has_wildcard_or_range = false;

        loop {
            self.skip_ws();
            let Some(b) = self.peek() else {
                break;
            };
            match b {
                b'.' => {
                    self.pos += 1;
                    self.skip_ws();
                    match self.peek() {
                        Some(b'*') => {
                            self.pos += 1;
                            has_wildcard_or_range = true;
                            legs.push(PathLeg::MemberWildcard);
                        }
                        Some(b'"') => {
                            let name = self.parse_quoted_member(span)?;
                            legs.push(PathLeg::Member(JsonKey(name)));
                        }
                        Some(_) => {
                            let name = self.parse_unquoted_member(span)?;
                            legs.push(PathLeg::Member(JsonKey(name)));
                        }
                        None => return Err(self.err(span)),
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'*') {
                        self.pos += 1;
                        self.skip_ws();
                        if self.peek() != Some(b']') {
                            return Err(self.err(span));
                        }
                        self.pos += 1;
                        has_wildcard_or_range = true;
                        legs.push(PathLeg::ArrayWildcard);
                    } else {
                        let first_idx = self.parse_array_index(span)?;
                        self.skip_ws();
                        if self
                            .bytes
                            .get(self.pos..self.pos + 2)
                            .is_some_and(|s| s.eq_ignore_ascii_case(b"to"))
                            && self
                                .bytes
                                .get(self.pos + 2)
                                .is_some_and(|c| c.is_ascii_whitespace())
                        {
                            self.pos += 2;
                            let end_idx = self.parse_array_index(span)?;
                            self.skip_ws();
                            if self.peek() != Some(b']') {
                                return Err(self.err(span));
                            }
                            self.pos += 1;
                            has_wildcard_or_range = true;
                            legs.push(PathLeg::ArrayRange(first_idx, end_idx));
                        } else if self.peek() == Some(b']') {
                            self.pos += 1;
                            legs.push(PathLeg::ArrayIndex(first_idx));
                        } else {
                            return Err(self.err(span));
                        }
                    }
                }
                b'*' if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.pos += 2;
                    has_wildcard_or_range = true;
                    legs.push(PathLeg::DoubleAsterisk);
                }
                _ => return Err(self.err(span)),
            }
        }

        // MySQL forbids trailing `**` (ellipsis must be followed by a leg).
        if matches!(legs.last(), Some(PathLeg::DoubleAsterisk)) {
            return Err(self.err(span));
        }

        Ok(JsonPath {
            legs,
            has_wildcard_or_range,
        })
    }
}

/// Parses a MySQL 8.4 JSONPath string (e.g. `$.a.b[0]`, `$.*`, `$[last]`, `$[0 to 2]`).
pub fn parse_json_path(raw: &str, span: Option<Span>) -> Result<JsonPath, SqlError> {
    let mut parser = PathParser::new(raw);
    parser.parse(span)
}

/// Ensures `path` contains no `*`, `**`, or `to` range tokens (MySQL error `3149`).
pub fn require_single_target_path(path: &JsonPath, span: Option<Span>) -> Result<(), SqlError> {
    if path.has_wildcard_or_range {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            3149,
            "42000",
            "In this situation, path expressions may not contain the * and ** tokens or an array range.",
            span,
        ));
    }
    Ok(())
}

/// Evaluates `path` against `doc`, pushing references to all matched nodes into `out`.
///
/// Uses an explicit heap work stack (zero call-stack recursion), and for recursive-descent paths
/// (`**`) per-path `(node_ptr, leg_idx)` memoization and a strict `MAX_PATH_EVAL_STEPS` work budget,
/// so that they cannot trigger exponential backtracking or stack overflow (`SEC_0003`).
pub fn eval_path<'a>(
    doc: &'a JsonValue,
    path: &JsonPath,
    out: &mut Vec<&'a JsonValue>,
    span: Option<Span>,
) -> Result<(), SqlError> {
    let mut steps = 0usize;
    let mut visited: HashSet<(usize, usize)> = HashSet::new();
    eval_path_legs(doc, &path.legs, out, &mut visited, &mut steps, span)
}

fn eval_path_legs<'a>(
    root: &'a JsonValue,
    legs: &[PathLeg],
    out: &mut Vec<&'a JsonValue>,
    visited: &mut HashSet<(usize, usize)>,
    steps: &mut usize,
    span: Option<Span>,
) -> Result<(), SqlError> {
    let descends = legs.contains(&PathLeg::DoubleAsterisk);
    let max_steps = if descends {
        MAX_PATH_EVAL_STEPS
    } else {
        MAX_PLAIN_PATH_STEPS
    };
    let mut stack: Vec<(&'a JsonValue, usize)> = vec![(root, 0)];
    while let Some((val, leg_idx)) = stack.pop() {
        if descends && !visited.insert((std::ptr::from_ref(val) as usize, leg_idx)) {
            continue;
        }
        *steps = steps.saturating_add(1);
        if *steps > max_steps {
            return Err(SqlError::limit_exceeded(
                format!("JSON path evaluation exceeded maximum step budget of {max_steps}"),
                span,
            ));
        }
        let Some(first) = legs.get(leg_idx) else {
            out.push(val);
            continue;
        };
        let next_idx = leg_idx + 1;
        match first {
            PathLeg::Member(name) => {
                if let JsonValue::Object(map) = val
                    && let Some(child) = map.get(name)
                {
                    stack.push((child, next_idx));
                }
            }
            PathLeg::MemberWildcard => {
                if let JsonValue::Object(map) = val {
                    for child in map.values().rev() {
                        stack.push((child, next_idx));
                    }
                }
            }
            PathLeg::ArrayIndex(idx) => match val {
                JsonValue::Array(items) => {
                    if let Some(pos) = idx.resolve_in_bounds(items.len()) {
                        stack.push((&items[pos], next_idx));
                    }
                }
                // MySQL 8.4 auto-wraps a non-array scalar/object as a 1-element array for `[0]`/`[last]`.
                other => {
                    if idx.resolve_in_bounds(1) == Some(0) {
                        stack.push((other, next_idx));
                    }
                }
            },
            PathLeg::ArrayRange(start_idx, end_idx) => match val {
                JsonValue::Array(items) => {
                    if !items.is_empty()
                        && let (Some(s), Some(e)) =
                            (start_idx.resolve(items.len()), end_idx.resolve(items.len()))
                        && s <= e
                        && s < items.len()
                    {
                        let hi = e.min(items.len() - 1);
                        for item in items[s..=hi].iter().rev() {
                            stack.push((item, next_idx));
                        }
                    }
                }
                other => {
                    if let (Some(sv), Some(ev)) = (start_idx.resolve(1), end_idx.resolve(1))
                        && sv == 0
                        && sv <= ev
                    {
                        stack.push((other, next_idx));
                    }
                }
            },
            PathLeg::ArrayWildcard => {
                if let JsonValue::Array(items) = val {
                    for item in items.iter().rev() {
                        stack.push((item, next_idx));
                    }
                }
            }
            PathLeg::DoubleAsterisk => {
                // Push children in reverse first, then `(val, next_idx)` last so pre-order visits
                // the current node first and children left-to-right (matching MySQL 8.4).
                match val {
                    JsonValue::Array(items) => {
                        for item in items.iter().rev() {
                            stack.push((item, leg_idx));
                        }
                    }
                    JsonValue::Object(map) => {
                        for child in map.values().rev() {
                            stack.push((child, leg_idx));
                        }
                    }
                    _ => {}
                }
                stack.push((val, next_idx));
            }
        }
    }
    Ok(())
}

/// Evaluates `JSON_EXTRACT(doc, paths...)`.
pub fn json_extract(
    doc: &JsonValue,
    paths: &[JsonPath],
    span: Option<Span>,
) -> Result<Option<JsonValue>, SqlError> {
    let wrap_array = paths.len() > 1 || paths.iter().any(|p| p.has_wildcard_or_range);
    let mut matches: Vec<&JsonValue> = Vec::new();
    let mut steps = 0usize;
    for path in paths {
        let mut visited: HashSet<(usize, usize)> = HashSet::new();
        eval_path_legs(
            doc,
            &path.legs,
            &mut matches,
            &mut visited,
            &mut steps,
            span,
        )?;
    }
    if matches.is_empty() {
        return Ok(None);
    }
    if wrap_array {
        Ok(Some(JsonValue::Array(
            matches.into_iter().cloned().collect::<Vec<_>>(),
        )))
    } else if matches.len() == 1 {
        Ok(Some(matches[0].clone()))
    } else {
        Ok(Some(JsonValue::Array(
            matches.into_iter().cloned().collect::<Vec<_>>(),
        )))
    }
}

/// Mode for `JSON_SET` / `JSON_INSERT` / `JSON_REPLACE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonModifyMode {
    Set,
    Insert,
    Replace,
}

/// Applies one `(path, new_val)` mutation to `doc` in place under `mode` (`SET`/`INSERT`/`REPLACE`).
pub fn json_modify(doc: &mut JsonValue, path: &JsonPath, new_val: JsonValue, mode: JsonModifyMode) {
    if path.legs.is_empty() {
        // Root path `$`: exists already, so Set and Replace overwrite; Insert is a no-op.
        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Replace) {
            *doc = new_val;
        }
        return;
    }
    json_modify_legs(doc, &path.legs, new_val, mode);
}

/// Follows existing members and elements along `legs`. A loop, not recursion: a path from a
/// statement or a bound parameter can be very long, and `[0]` on a scalar matches the scalar
/// itself, so its length is not bounded by the document.
fn json_descend<'a>(mut cur: &'a mut JsonValue, legs: &[PathLeg]) -> Option<&'a mut JsonValue> {
    for leg in legs {
        cur = match leg {
            PathLeg::Member(name) => match cur {
                JsonValue::Object(map) => map.get_mut(name)?,
                _ => return None,
            },
            PathLeg::ArrayIndex(idx) => match cur {
                JsonValue::Array(items) => {
                    let pos = idx.resolve_in_bounds(items.len())?;
                    &mut items[pos]
                }
                other => {
                    idx.resolve_in_bounds(1)?;
                    other
                }
            },
            _ => return None,
        };
    }
    Some(cur)
}

fn json_modify_legs(
    root: &mut JsonValue,
    legs: &[PathLeg],
    new_val: JsonValue,
    mode: JsonModifyMode,
) {
    let Some((last, parents)) = legs.split_last() else {
        return;
    };
    let Some(cur) = json_descend(root, parents) else {
        return;
    };
    match last {
        PathLeg::Member(name) => {
            if let JsonValue::Object(map) = cur {
                let key = name.clone();
                let exists = map.contains_key(&key);
                match mode {
                    JsonModifyMode::Set => {
                        map.insert(key, new_val);
                    }
                    JsonModifyMode::Insert => {
                        if !exists {
                            map.insert(key, new_val);
                        }
                    }
                    JsonModifyMode::Replace => {
                        if exists {
                            map.insert(key, new_val);
                        }
                    }
                }
            }
        }
        PathLeg::ArrayIndex(idx) => match cur {
            JsonValue::Array(items) => {
                let len = items.len();
                match idx.resolve(len) {
                    Some(pos) if pos < len => {
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Replace) {
                            items[pos] = new_val;
                        }
                    }
                    Some(_) => {
                        // Past end of array: append for SET / INSERT, no-op for REPLACE.
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Insert) {
                            items.push(new_val);
                        }
                    }
                    // `last - k` before the first element, or `last` in an empty array.
                    None => {
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Insert) {
                            items.insert(0, new_val);
                        }
                    }
                }
            }
            other => {
                // MySQL auto-wraps non-array parent as `[other]` for `[0]` or `[>0]`:
                match idx.resolve(1) {
                    Some(0) => {
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Replace) {
                            *other = new_val;
                        }
                    }
                    Some(_) => {
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Insert) {
                            let prev = std::mem::replace(other, JsonValue::Null);
                            *other = JsonValue::Array(vec![prev, new_val]);
                        }
                    }
                    None => {
                        if matches!(mode, JsonModifyMode::Set | JsonModifyMode::Insert) {
                            let prev = std::mem::replace(other, JsonValue::Null);
                            *other = JsonValue::Array(vec![new_val, prev]);
                        }
                    }
                }
            }
        },
        _ => {}
    }
}

/// Removes the target matched by `path` (which must not be `$` and must not contain wildcards).
pub fn json_remove(
    doc: &mut JsonValue,
    path: &JsonPath,
    span: Option<Span>,
) -> Result<(), SqlError> {
    require_single_target_path(path, span)?;
    if path.legs.is_empty() {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            3153,
            "42000",
            "The path expression '$' is not allowed in this context.",
            span,
        ));
    }
    json_remove_legs(doc, &path.legs);
    Ok(())
}

fn json_remove_legs(root: &mut JsonValue, legs: &[PathLeg]) {
    let Some((last, parents)) = legs.split_last() else {
        return;
    };
    let Some(cur) = json_descend(root, parents) else {
        return;
    };
    match last {
        PathLeg::Member(name) => {
            if let JsonValue::Object(map) = cur {
                map.remove(name);
            }
        }
        PathLeg::ArrayIndex(idx) => {
            if let JsonValue::Array(items) = cur
                && let Some(pos) = idx.resolve_in_bounds(items.len())
            {
                items.remove(pos);
            }
        }
        _ => {}
    }
}

/// Evaluates MySQL 8.4 `JSON_CONTAINS(target, candidate)`.
pub fn json_contains(target: &JsonValue, candidate: &JsonValue) -> bool {
    match (target, candidate) {
        (JsonValue::Object(tmap), JsonValue::Object(cmap)) => cmap
            .iter()
            .all(|(k, cv)| tmap.get(k).is_some_and(|tv| json_contains(tv, cv))),
        (JsonValue::Array(tarr), JsonValue::Array(carr)) => carr
            .iter()
            .all(|ce| tarr.iter().any(|te| json_contains(te, ce))),
        (JsonValue::Array(tarr), other) => tarr.iter().any(|te| json_contains(te, other)),
        (t, c) => json_compare(t, c) == Ordering::Equal,
    }
}

/// Evaluates `JSON_LENGTH` on a resolved JSON node.
pub fn json_node_length(val: &JsonValue) -> i64 {
    match val {
        JsonValue::Array(items) => items.len() as i64,
        JsonValue::Object(map) => map.len() as i64,
        _ => 1,
    }
}

/// Evaluates `JSON_KEYS` on a resolved JSON node (returns `None` when not an object).
pub fn json_node_keys(val: &JsonValue) -> Option<JsonValue> {
    match val {
        JsonValue::Object(map) => Some(JsonValue::Array(
            map.keys().map(|k| JsonValue::String(k.0.clone())).collect(),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8259_parse_and_mysql_canonical_ordering() {
        // MySQL sorts object keys by UTF-8 byte length first, then lexicographically.
        let v = parse_json(r#"{"bb": 1, "z": 2, "aa": 3, "a": 4}"#, None).unwrap();
        assert_eq!(
            v.to_canonical_string(),
            r#"{"a": 4, "z": 2, "aa": 3, "bb": 1}"#
        );

        // Duplicate keys keep last value.
        let dup = parse_json(r#"{"a": 1, "a": 2}"#, None).unwrap();
        assert_eq!(dup.to_canonical_string(), r#"{"a": 2}"#);

        // Surrogate pair (U+1F600 grinning face) + escapes.
        let uni = parse_json(r#""hi \uD83D\uDE00 \n\t\"\\""#, None).unwrap();
        assert_eq!(uni, JsonValue::String("hi 😀 \n\t\"\\".to_owned()));

        // Strict rejections.
        assert!(parse_json("", None).is_err());
        assert!(parse_json("{a: 1}", None).is_err());
        assert!(parse_json("[1, 2,]", None).is_err());
        assert!(parse_json("01", None).is_err());
        assert!(parse_json(r#""\uD800""#, None).is_err());
        assert!(parse_json("1 2", None).is_err());
        assert!(parse_json("true", None).is_ok());
        assert!(parse_json("TRUE", None).is_err());
    }

    #[test]
    fn json_path_extract_modify_remove_contains() {
        let mut doc = parse_json(
            r#"{"user": {"name": "Alice", "scores": [10, 20, 30]}}"#,
            None,
        )
        .unwrap();

        let p_name = parse_json_path("$.user.name", None).unwrap();
        assert_eq!(
            json_extract(&doc, &[p_name], None).unwrap().unwrap(),
            JsonValue::String("Alice".to_owned())
        );

        let p_last = parse_json_path("$.user.scores[last]", None).unwrap();
        assert_eq!(
            json_extract(&doc, &[p_last], None).unwrap().unwrap(),
            JsonValue::Int(30)
        );

        let p_wild = parse_json_path("$.user.*", None).unwrap();
        assert_eq!(
            json_extract(&doc, &[p_wild], None)
                .unwrap()
                .unwrap()
                .to_canonical_string(),
            r#"["Alice", [10, 20, 30]]"#
        );

        // SET, INSERT, REPLACE, REMOVE
        let p_role = parse_json_path("$.user.role", None).unwrap();
        json_modify(
            &mut doc,
            &p_role,
            JsonValue::String("admin".to_owned()),
            JsonModifyMode::Insert,
        );
        // INSERT existing key is a no-op.
        json_modify(
            &mut doc,
            &p_role,
            JsonValue::String("guest".to_owned()),
            JsonModifyMode::Insert,
        );
        assert_eq!(
            json_extract(&doc, std::slice::from_ref(&p_role), None)
                .unwrap()
                .unwrap(),
            JsonValue::String("admin".to_owned())
        );
        json_modify(
            &mut doc,
            &p_role,
            JsonValue::String("owner".to_owned()),
            JsonModifyMode::Replace,
        );
        assert_eq!(
            json_extract(&doc, std::slice::from_ref(&p_role), None)
                .unwrap()
                .unwrap(),
            JsonValue::String("owner".to_owned())
        );
        json_remove(&mut doc, &p_role, None).unwrap();
        assert!(json_extract(&doc, &[p_role], None).unwrap().is_none());

        // JSON_CONTAINS
        let cand = parse_json(r#"{"user": {"scores": [30]}}"#, None).unwrap();
        assert!(json_contains(&doc, &cand));
        let bad_cand = parse_json(r#"{"user": {"scores": [99]}}"#, None).unwrap();
        assert!(!json_contains(&doc, &bad_cand));
    }

    #[test]
    fn json_path_repeated_recursive_descent_is_bounded() {
        // Build a 30-level nested object; without (node, leg_idx) memoization,
        // repeated `**` legs would revisit nodes exponentially (~2^30 steps).
        let mut chain = String::from(r#"{"target": 42}"#);
        for i in 0..30 {
            chain = format!(r#"{{"n": {chain}, "k": {i}}}"#);
        }
        let doc = parse_json(&chain, None).unwrap();
        // 40 repeated recursive-descent legs: `$**.n**.n...**.target`
        let mut path_str = String::from("$");
        for _ in 0..20 {
            path_str.push_str("**.n");
        }
        path_str.push_str("**.target");
        let path = parse_json_path(&path_str, None).unwrap();
        let res = json_extract(&doc, &[path], None).unwrap().unwrap();
        assert_eq!(res.to_canonical_string(), "[42]");

        // Also test consecutive `**` (`$********************.target`)
        let consec = format!("${}.target", "**".repeat(30));
        let consec_path = parse_json_path(&consec, None).unwrap();
        let res2 = json_extract(&doc, &[consec_path], None).unwrap().unwrap();
        assert_eq!(res2.to_canonical_string(), "[42]");

        // Verify MAX_PATH_EVAL_STEPS hard budget triggers LimitExceeded on massive state space
        // (150 objects x 600 legs > 65_536 distinct (node, leg_idx) states).
        let mut arr = String::from("[");
        for i in 0..150 {
            if i > 0 {
                arr.push(',');
            }
            arr.push_str(r#"{"x": 1}"#);
        }
        arr.push(']');
        let big_doc = parse_json(&arr, None).unwrap();
        let huge_path_str = format!("${}.x", "**".repeat(600));
        let huge_path = parse_json_path(&huge_path_str, None).unwrap();
        let err = json_extract(&big_doc, &[huge_path], None).unwrap_err();
        assert_eq!(err.category, ErrorCategory::LimitExceeded);
    }

    #[test]
    fn json_comparison_matches_mysql_precedence() {
        let null_v = JsonValue::Null;
        let num_i = JsonValue::Int(1);
        let num_d = JsonValue::Double(1.0);
        let str_v = JsonValue::String("1".to_owned());
        let obj_v = parse_json("{}", None).unwrap();
        let arr_v = parse_json("[]", None).unwrap();
        let bool_f = JsonValue::Bool(false);
        let bool_t = JsonValue::Bool(true);

        assert_eq!(json_compare(&num_i, &num_d), Ordering::Equal);
        assert!(json_compare(&null_v, &num_i) == Ordering::Less);
        assert!(json_compare(&num_i, &str_v) == Ordering::Less);
        assert!(json_compare(&str_v, &obj_v) == Ordering::Less);
        assert!(json_compare(&obj_v, &arr_v) == Ordering::Less);
        assert!(json_compare(&arr_v, &bool_f) == Ordering::Less);
        assert!(json_compare(&bool_f, &bool_t) == Ordering::Less);
    }
}
