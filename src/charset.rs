//! Conversion between the connection character sets and the UTF-8 the server works in.
//! MySQL's `latin1` is Windows-1252, with the five bytes that code page leaves out mapped to
//! the control characters of the same number.

use std::borrow::Cow;

use crate::error::SqlError;
use crate::types::{ColumnMeta, Value};

/// Code points of the Windows-1252 bytes `0x80..=0x9F`.
const HIGH: [u16; 32] = [
    0x20AC, 0x81, 0x201A, 0x192, 0x201E, 0x2026, 0x2020, 0x2021, 0x2C6, 0x2030, 0x160, 0x2039,
    0x152, 0x8D, 0x17D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x2DC,
    0x2122, 0x161, 0x203A, 0x153, 0x9D, 0x17E, 0x178,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Narrow {
    Latin1,
    Ascii,
}

impl Narrow {
    /// `None` for the character sets that need no conversion.
    pub(crate) fn of(name: &str) -> Option<Self> {
        match name {
            "latin1" => Some(Self::Latin1),
            "ascii" => Some(Self::Ascii),
            _ => None,
        }
    }

    const fn collation_id(self) -> u16 {
        match self {
            Self::Latin1 => 8,
            Self::Ascii => 11,
        }
    }

    /// Text from the client's bytes.
    pub(crate) fn decode(self, bytes: &[u8]) -> Result<String, SqlError> {
        if self == Self::Ascii
            && let Some(at) = bytes.iter().position(|b| !b.is_ascii())
        {
            let shown: String = bytes[at..]
                .iter()
                .take(3)
                .map(|b| format!("\\x{b:02X}"))
                .collect();
            return Err(SqlError::new(
                crate::error::ErrorCategory::TypeError,
                1300,
                "HY000",
                format!("Invalid ascii character string: '{shown}'"),
                None,
            ));
        }
        Ok(bytes
            .iter()
            .map(|&b| match b {
                0x80..=0x9F => {
                    char::from_u32(u32::from(HIGH[usize::from(b - 0x80)])).unwrap_or('?')
                }
                _ => char::from(b),
            })
            .collect())
    }

    /// The client's bytes for `text`; a character it lacks becomes `?`.
    pub(crate) fn encode(self, text: &str) -> Vec<u8> {
        text.chars()
            .map(|c| {
                let code = u32::from(c);
                match self {
                    _ if code < 0x80 => code as u8,
                    Self::Ascii => b'?',
                    Self::Latin1 => {
                        if let Some(i) = HIGH.iter().position(|&h| u32::from(h) == code) {
                            0x80 + i as u8
                        } else if (0xA0..=0xFF).contains(&code) {
                            code as u8
                        } else {
                            b'?'
                        }
                    }
                }
            })
            .collect()
    }

    /// Converts the text values of a result, and names the character set in its columns.
    pub(crate) fn recode_result(self, columns: &mut [ColumnMeta], rows: &mut [Vec<Value>]) {
        for column in columns.iter_mut() {
            if column.col_type.is_text_like() && column.collation_id != 63 {
                column.collation_id = self.collation_id();
            }
        }
        for value in rows.iter_mut().flatten() {
            let text: Cow<'_, str> = match value {
                Value::Text(t) if !t.is_ascii() => Cow::Borrowed(t),
                Value::Enum { label, .. } | Value::Set { label, .. } if !label.is_ascii() => {
                    Cow::Borrowed(label)
                }
                Value::Json(t) if !t.is_ascii() => Cow::Borrowed(t),
                _ => continue,
            };
            let bytes = self.encode(&text).into_boxed_slice();
            *value = Value::Bytes(bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_is_windows_1252_and_round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        let text = Narrow::Latin1.decode(&all).unwrap();
        assert_eq!(Narrow::Latin1.encode(&text), all);
        assert_eq!(
            Narrow::Latin1.decode(b"\x80\xe9").unwrap(),
            "\u{20ac}\u{e9}"
        );
        assert_eq!(Narrow::Latin1.encode("a\u{4e00}"), b"a?");
        assert_eq!(Narrow::Ascii.decode(b"\xe9").unwrap_err().errno, 1300);
    }
}
