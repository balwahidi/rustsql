//! `mysqldump` writes triggers between `DELIMITER` lines, which are commands of the `mysql` client
//! and not SQL.

use std::borrow::Cow;

use crate::lexer::{QuoteRules, quoted_parts};

/// `sql` with the `DELIMITER` lines blanked and the other delimiter back to `;`, keeping every line
/// number. The statement splitter itself keeps a `BEGIN ... END` body together.
pub(super) fn without_delimiter_commands(sql: &str) -> Cow<'_, str> {
    if !sql.lines().any(|line| delimiter_of(line).is_some()) {
        return Cow::Borrowed(sql);
    }
    let mut is_quoted = in_quotes(sql);
    let mut out = String::with_capacity(sql.len());
    let mut delimiter = ";";
    let mut start = 0;
    for line in sql.split_inclusive('\n') {
        let text = line.trim_end();
        let command = delimiter_of(line).filter(|_| !is_quoted(start));
        start += line.len();
        if let Some(next) = command {
            delimiter = next;
        } else if delimiter != ";"
            && let Some(body) = text.strip_suffix(delimiter)
        {
            out.push_str(body);
            out.push(';');
        } else {
            // It can be a part of a string, blanks at the end included.
            out.push_str(line);
            continue;
        }
        out.push('\n');
    }
    Cow::Owned(out)
}

/// Tells of positions, which only go up, whether they are inside a string. The file can change the
/// `sql_mode`, and then the quotes, so each way to read them has to agree.
fn in_quotes(sql: &str) -> impl FnMut(usize) -> bool {
    let rules = [(false, false), (false, true), (true, false)];
    let mut readings = rules.map(|(no_backslash_escapes, ansi_quotes)| {
        let rules = QuoteRules {
            no_backslash_escapes,
            ansi_quotes,
        };
        quoted_parts(sql, rules).into_iter().peekable()
    });
    move |at| {
        readings.iter_mut().all(|parts| {
            while parts.next_if(|part| part.end <= at).is_some() {}
            parts.peek().is_some_and(|part| part.start < at)
        })
    }
}

/// The delimiter that a `DELIMITER` command line names.
fn delimiter_of(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    words
        .next()
        .filter(|word| word.eq_ignore_ascii_case("DELIMITER"))?;
    words.next()
}
