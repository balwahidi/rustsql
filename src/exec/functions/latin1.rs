//! Upper and lower case in `latin1`, where MySQL pairs fewer letters than in UTF-8.

use super::*;
use crate::collation::TextCharset;

pub(in crate::exec) fn is_latin1(of: DerivedCollation) -> bool {
    matches!(of.charset, TextCharset::Legacy(name) if name.starts_with("latin1"))
}

/// Whether `latin1` has the text in another case than UTF-8. The letters of a code page that MySQL
/// has no pairs for are rare, so that the character set of other texts does not matter.
pub(in crate::exec) fn latin1_differs(text: &str, upper: bool) -> bool {
    let unpaired = if upper { "µÿšœžƒ" } else { "ŠŒŽŸ" };
    !text.is_ascii() && text.contains(|c| unpaired.contains(c))
}

pub(in crate::exec) fn latin1_in_case(text: &str, upper: bool) -> String {
    let in_case = |c: char| match c {
        '×' | '÷' | 'ß' | 'ÿ' => c,
        _ if c.is_ascii() && upper => c.to_ascii_uppercase(),
        _ if c.is_ascii() => c.to_ascii_lowercase(),
        'à'..='þ' if upper => char::from(c as u8 - 0x20),
        'À'..='Þ' if !upper => char::from(c as u8 + 0x20),
        _ => c,
    };
    text.chars().map(in_case).collect()
}
