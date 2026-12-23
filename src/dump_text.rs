//! Text of SQL written by `mysqldump`, which by default puts the raw bytes of binary values
//! inside `_binary '...'` literals. Such a file, or a query that carries part of it, is not UTF-8.

use std::borrow::Cow;

/// Returns `bytes` as SQL text. A `_binary` string literal whose content is not UTF-8 becomes a
/// hexadecimal literal of the same bytes. Anything else that is not UTF-8 is an error: the
/// position of the first such byte.
pub fn sql_text_from_bytes(
    bytes: &[u8],
    no_backslash_escapes: bool,
) -> Result<Cow<'_, str>, usize> {
    let first_error = match std::str::from_utf8(bytes) {
        Ok(text) => return Ok(Cow::Borrowed(text)),
        Err(error) => error.valid_up_to(),
    };
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 2);
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            quote @ (b'\'' | b'"') => {
                let Some(end) = closing_quote(bytes, i, no_backslash_escapes) else {
                    break;
                };
                let content = &bytes[i + 1..end];
                if std::str::from_utf8(content).is_err()
                    && let Some(introducer) = binary_introducer(&bytes[..i])
                {
                    out.extend_from_slice(&bytes[copied..introducer]);
                    push_hex_literal(&mut out, content, quote, no_backslash_escapes);
                    copied = end + 1;
                }
                i = end + 1;
            }
            b'`' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                i += 1;
            }
            b'#' => i = end_of_line(bytes, i),
            b'-' if bytes.get(i + 1) == Some(&b'-')
                && bytes.get(i + 2).is_none_or(|&b| b <= b' ') =>
            {
                i = end_of_line(bytes, i);
            }
            // The inside of `/*! ... */` is statement text, so only plain comments are skipped.
            b'/' if bytes.get(i + 1) == Some(&b'*') && bytes.get(i + 2) != Some(&b'!') => {
                i += 2;
                while i < bytes.len() && !bytes[i..].starts_with(b"*/") {
                    i += 1;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    out.extend_from_slice(&bytes[copied..]);
    String::from_utf8(out)
        .map(Cow::Owned)
        .map_err(|_| first_error)
}

/// The statement of a client whose character set is not UTF-8. `_binary` literals keep
/// their bytes.
pub(crate) fn narrow_sql_text(
    bytes: &[u8],
    charset: crate::charset::Narrow,
    no_backslash_escapes: bool,
) -> Result<String, crate::error::SqlError> {
    let mut out = String::with_capacity(bytes.len());
    let (mut copied, mut i) = (0, 0);
    while i < bytes.len() {
        if matches!(bytes[i], b'\'' | b'"')
            && let Some(end) = closing_quote(bytes, i, no_backslash_escapes)
        {
            if let Some(introducer) = binary_introducer(&bytes[..i]) {
                out.push_str(&charset.decode(&bytes[copied..introducer])?);
                let mut hex = Vec::new();
                push_hex_literal(&mut hex, &bytes[i + 1..end], bytes[i], no_backslash_escapes);
                out.push_str(&String::from_utf8_lossy(&hex));
                copied = end + 1;
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out.push_str(&charset.decode(&bytes[copied..])?);
    Ok(out)
}

fn end_of_line(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |n| from + n)
}

/// Position of the quote that ends the string literal opened at `open`.
fn closing_quote(bytes: &[u8], open: usize, no_backslash_escapes: bool) -> Option<usize> {
    let quote = bytes[open];
    let mut i = open + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && !no_backslash_escapes {
            i += 2;
        } else if bytes[i] != quote {
            i += 1;
        } else if bytes.get(i + 1) == Some(&quote) {
            i += 2;
        } else {
            return Some(i);
        }
    }
    None
}

/// Start of the `_binary` introducer that `before` ends with.
fn binary_introducer(before: &[u8]) -> Option<usize> {
    let end = before.iter().rposition(|b| !b.is_ascii_whitespace())? + 1;
    let start = end.checked_sub(b"_binary".len())?;
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$';
    (before[start..end].eq_ignore_ascii_case(b"_binary")
        && !before[..start].last().is_some_and(is_name))
    .then_some(start)
}

fn push_hex_literal(out: &mut Vec<u8>, content: &[u8], quote: u8, no_backslash_escapes: bool) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.extend_from_slice(b"X'");
    let mut push = |byte: u8| {
        out.push(DIGITS[usize::from(byte >> 4)]);
        out.push(DIGITS[usize::from(byte & 15)]);
    };
    let mut i = 0;
    while i < content.len() {
        let byte = content[i];
        if byte == b'\\' && !no_backslash_escapes && i + 1 < content.len() {
            i += 1;
            match content[i] {
                b'0' => push(0),
                b'b' => push(8),
                b'n' => push(b'\n'),
                b'r' => push(b'\r'),
                b't' => push(b'\t'),
                b'Z' => push(26),
                // These two keep their backslash, as in any MySQL string.
                other @ (b'%' | b'_') => {
                    push(b'\\');
                    push(other);
                }
                other => push(other),
            }
        } else {
            push(byte);
            if byte == quote {
                // A doubled quote stands for one.
                i += 1;
            }
        }
        i += 1;
    }
    out.push(b'\'');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        sql_text_from_bytes(bytes, false).unwrap().into_owned()
    }

    #[test]
    fn only_binary_literals_that_are_not_utf8_are_rewritten() {
        assert_eq!(text(b"SELECT 'a', _binary 'b'"), "SELECT 'a', _binary 'b'");
        assert_eq!(
            text(b"/*!40000 (_binary '\xff\\0\\'\\\\''x', _binary 'ok', 'caf\xc3\xa9') */"),
            "/*!40000 (X'FF00275C2778', _binary 'ok', 'caf\u{e9}') */"
        );
        assert_eq!(
            text(b"-- it's\n/* don't */ `a'b` _BINARY\"\xfe\""),
            "-- it's\n/* don't */ `a'b` X'FE'"
        );
        assert_eq!(sql_text_from_bytes(b"SELECT '\xff'", false), Err(8));
        assert_eq!(sql_text_from_bytes(b"x_binary '\xff'", false), Err(10));
        assert_eq!(sql_text_from_bytes(b"_binary '\xff", false), Err(9));
    }
}
