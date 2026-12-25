//! The options of `CREATE DATABASE` and `ALTER DATABASE`.

use super::{Parser, TokenKind};
use crate::catalog::NamedCollation;
use crate::error::SqlError;

impl Parser<'_> {
    /// The default collation that the options at the end of the statement name. `altered` takes
    /// `READ ONLY` too and needs at least one option.
    pub(super) fn parse_database_options(
        &mut self,
        altered: bool,
    ) -> Result<Option<NamedCollation>, SqlError> {
        let mut charset: Option<String> = None;
        let mut collation: Option<NamedCollation> = None;
        let mut any = false;
        loop {
            if self.consume_encryption_option()? || (altered && self.consume_read_only_option()?) {
                any = true;
                continue;
            }
            let had_default = self.consume_kw("DEFAULT")?;
            if had_default && self.consume_encryption_option()? {
                any = true;
                continue;
            }
            let is_charset = self.consume_kw("CHARSET")?
                || if self.consume_kw("CHARACTER")? || self.consume_kw("CHAR")? {
                    self.expect_kw("SET")?;
                    true
                } else {
                    false
                };
            if is_charset {
                self.consume_equals()?;
                let (name, span) = self.parse_word_or_str("character set name")?;
                let name = self.check_charset(&name, span)?;
                if let Some(first) = charset.filter(|first| *first != name) {
                    return Err(SqlError::conflicting_charsets(&first, &name, span));
                }
                charset = Some(name);
            } else if self.consume_kw("COLLATE")? {
                self.consume_equals()?;
                let (name, span) = self.parse_word_or_str("collation name")?;
                self.warn_of_collation(&name);
                let named = NamedCollation::from_name(&name)
                    .ok_or_else(|| SqlError::unknown_collation(&name, Some(span)))?;
                let of = named.charset_name();
                if let Some(charset) = charset.filter(|charset| charset != of) {
                    let error = SqlError::collation_charset_mismatch(&name, &charset, Some(span));
                    return Err(error);
                }
                charset = Some(of.to_owned());
                collation = Some(named);
            } else if had_default || (altered && !any) {
                return Err(self.unexpected_token("CHARACTER SET, CHARSET, or COLLATE"));
            } else {
                break;
            }
            any = true;
        }
        let of_charset = |name: String| NamedCollation::of_charset(&name);
        Ok(collation.or_else(|| charset.and_then(of_charset)))
    }

    fn consume_equals(&mut self) -> Result<(), SqlError> {
        if matches!(self.current.kind, TokenKind::Eq) {
            self.advance()?;
        }
        Ok(())
    }
}
