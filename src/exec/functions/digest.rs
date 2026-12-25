//! `STATEMENT_DIGEST` and `STATEMENT_DIGEST_TEXT`.

use super::string::{string_value, text_result};
use super::*;
use crate::lexer::{Lexer, TokenKind};
use crate::parser::check_statement;
use crate::session::sysvars::MODE_IGNORE_SPACE;
use crate::statement_digest::{Modes, StatementDigest};

fn could_not_parse(error: &SqlError, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Syntax,
        3676,
        "HY000",
        format!(
            "Could not parse argument to digest function: \"{}\".",
            error.message
        ),
        Some(span),
    )
}

/// The digest of the statement in the argument, `None` for `NULL`.
fn digest(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<Option<StatementDigest>, SqlError> {
    let Some(text) = call.string(0)? else {
        return Ok(None);
    };
    let config = call.ctx.config;
    let text = String::from_utf8_lossy(&text.bytes);
    let mut tokens = Vec::new();
    let mut read = || {
        let mut lexer =
            Lexer::new(&text, config.no_backslash_escapes).with_ansi_quotes(config.ansi_quotes);
        loop {
            let token = lexer.next_token()?;
            if matches!(token.kind, TokenKind::Eof) {
                break;
            }
            tokens.push(token);
        }
        if tokens.is_empty() {
            return Err(SqlError::empty_query(None));
        }
        check_statement(&text, config)
    };
    read().map_err(|error| could_not_parse(&error, call.span))?;
    let modes = Modes {
        pipes_as_concat: config.pipes_as_concat,
        ignore_space: config.has_mode(MODE_IGNORE_SPACE),
    };
    Ok(Some(StatementDigest::of(&text, &tokens, modes)))
}

fn shown(
    call: &mut Call<'_, '_, '_, '_, '_>,
    text: fn(&StatementDigest) -> String,
) -> Result<EvalValue<'static>, SqlError> {
    Ok(digest(call)?.map_or(EvalValue::Null, |digest| {
        string_value(false, text(&digest).into_bytes())
    }))
}

const DIGEST: Function = Function {
    min_args: 1,
    max_args: 1,
    // It depends on the SQL mode.
    check_ok: false,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["STATEMENT_DIGEST"],
        result: |_| Ok(text_result(false, 64, false)),
        eval: |call| shown(call, StatementDigest::hash),
        ..DIGEST
    },
    Function {
        names: &["STATEMENT_DIGEST_TEXT"],
        result: |_| Ok(text_result(false, u64::from(u32::MAX), false)),
        eval: |call| shown(call, StatementDigest::text),
        ..DIGEST
    },
];
