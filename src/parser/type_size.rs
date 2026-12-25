//! The sizes of the types `DECIMAL(p, s)`, `TIME(n)`, `DATETIME(n)` and `TIMESTAMP(n)` in a column
//! or a `CAST`.

use super::Parser;
use crate::error::{ErrorCategory, SqlError};
use crate::lexer::TokenKind;
use crate::types::{MAX_DECIMAL_PRECISION, MAX_DECIMAL_SCALE};

/// What `DECIMAL` alone is, and also `DECIMAL(0)`.
const DEFAULT_PRECISION: u8 = 10;

/// Most digits of a fraction of a second.
const MAX_FRACTION_DIGITS: usize = 6;

/// `expr` if it is a column, else nothing.
fn column_name(expr: &str) -> &str {
    let name = expr.rsplit('.').next().unwrap_or("");
    let name = name.trim_matches('`');
    let is_name = name.starts_with(|c: char| c.is_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
        && !["NULL", "TRUE", "FALSE"]
            .iter()
            .any(|word| name.eq_ignore_ascii_case(word));
    if is_name { name } else { "" }
}

impl Parser<'_> {
    /// The `(n)` after a type with a time, 0 if there is none.
    pub(super) fn parse_fraction_digits(&mut self, owner: &str) -> Result<u8, SqlError> {
        if !matches!(self.current.kind, TokenKind::LParen) {
            return Ok(0);
        }
        self.advance()?;
        let span = self.current.span;
        let digits = self.parse_usize_lit("fractional seconds precision")?;
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        if digits > MAX_FRACTION_DIGITS {
            return Err(SqlError::new(
                ErrorCategory::Syntax,
                1426,
                "42000",
                format!(
                    "Too-big precision {digits} specified for '{owner}'. Maximum is {MAX_FRACTION_DIGITS}."
                ),
                Some(span),
            ));
        }
        Ok(digits as u8)
    }

    /// `owner` is the column, or the text of the expression that is cast.
    pub(super) fn parse_decimal_size(&mut self, owner: &str) -> Result<(u8, u8), SqlError> {
        if !matches!(self.current.kind, TokenKind::LParen) {
            return Ok((DEFAULT_PRECISION, 0));
        }
        self.advance()?;
        let precision_at = self.current.span;
        let precision = self.parse_usize_lit("DECIMAL precision")?;
        let mut scale_at = precision_at;
        let mut scale = 0;
        if matches!(self.current.kind, TokenKind::Comma) {
            self.advance()?;
            scale_at = self.current.span;
            scale = self.parse_usize_lit("DECIMAL scale")?;
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        let error = |errno, message, span| {
            Err(SqlError::new(
                ErrorCategory::Syntax,
                errno,
                "42000",
                message,
                Some(span),
            ))
        };
        if scale > usize::from(MAX_DECIMAL_SCALE) {
            let message = format!(
                "Too big scale {scale} specified for column '{owner}'. Maximum is {MAX_DECIMAL_SCALE}."
            );
            return error(1425, message, scale_at);
        }
        if precision > usize::from(MAX_DECIMAL_PRECISION) {
            let message = format!(
                "Too-big precision {precision} specified for '{owner}'. Maximum is {MAX_DECIMAL_PRECISION}."
            );
            return error(1426, message, precision_at);
        }
        if (precision, scale) == (0, 0) {
            return Ok((DEFAULT_PRECISION, 0));
        }
        if scale > precision {
            let message = format!(
                "For float(M,D), double(M,D) or decimal(M,D), M must be >= D (column '{}').",
                column_name(owner)
            );
            return error(1427, message, scale_at);
        }
        Ok((precision as u8, scale as u8))
    }
}
