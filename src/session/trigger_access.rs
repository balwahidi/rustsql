//! What a trigger body does with the `NEW` and `OLD` rows of its table. MySQL requires the
//! definer to have `SELECT` on the table to read them and `UPDATE` to assign to `NEW`.

use super::*;
use crate::lexer::{Lexer, TokenKind};

/// The first column of `NEW` that the body assigns.
fn assigned_column<'a>(stmts: &'a [TriggerStmt<'_>]) -> Option<&'a str> {
    stmts.iter().find_map(|stmt| match stmt {
        TriggerStmt::Set(items) => items.iter().find_map(|item| match item {
            TriggerSetTarget::New { column, .. } => Some(column.name.as_ref()),
            _ => None,
        }),
        TriggerStmt::If {
            branches,
            else_body,
            ..
        } => branches
            .iter()
            .find_map(|(_, body)| assigned_column(body))
            .or_else(|| assigned_column(else_body)),
        _ => None,
    })
}

fn assignments(stmts: &[TriggerStmt<'_>]) -> usize {
    stmts
        .iter()
        .map(|stmt| match stmt {
            TriggerStmt::Set(items) => items
                .iter()
                .filter(|item| matches!(item, TriggerSetTarget::New { .. }))
                .count(),
            TriggerStmt::If {
                branches,
                else_body,
                ..
            } => {
                branches
                    .iter()
                    .map(|(_, body)| assignments(body))
                    .sum::<usize>()
                    + assignments(else_body)
            }
            _ => 0,
        })
        .sum()
}

/// The columns that `sql` names through `NEW.` or `OLD.`, in order.
fn pseudo_row_columns(sql: &str, no_backslash_escapes: bool) -> Vec<String> {
    let mut lexer = Lexer::new(sql, no_backslash_escapes);
    let mut columns = Vec::new();
    // 1 after `NEW` or `OLD`, 2 after the dot that follows.
    let mut state = 0;
    while let Ok(token) = lexer.next_token() {
        state = match (&token.kind, state) {
            (TokenKind::Eof, _) => break,
            (TokenKind::Dot, 1) => 2,
            (TokenKind::Word(word), 2) => {
                columns.push((*word).to_owned());
                0
            }
            (TokenKind::QuotedIdent(word), 2) => {
                columns.push(word.to_string());
                0
            }
            (TokenKind::Word(word), _)
                if word.eq_ignore_ascii_case("NEW") || word.eq_ignore_ascii_case("OLD") =>
            {
                1
            }
            _ => 0,
        };
    }
    columns
}

/// Checks that `user` may do what the body does with the rows of `db.table`.
pub(super) fn check_row_access(
    store: &AccountStore,
    (user, host): (&str, &str),
    (db, table): (&str, &str),
    body: &[TriggerStmt<'_>],
    body_sql: &str,
    no_backslash_escapes: bool,
) -> Result<(), SqlError> {
    let columns = pseudo_row_columns(body_sql, no_backslash_escapes);
    let denied = |privilege, command: &str, column: &str| {
        store
            .check_privilege(user, host, Some(db), Some(table), privilege, command)
            .map_err(|mut err| {
                err.errno = 1143;
                err.message = format!(
                    "{command} command denied to user '{user}'@'{host}' for column '{column}' \
                     in table '{table}'"
                );
                err
            })
    };
    if let Some(column) = assigned_column(body) {
        denied(Privilege::UPDATE, "UPDATE", column)?;
    }
    if columns.len() > assignments(body)
        && let Some(column) = columns.last()
    {
        denied(Privilege::SELECT, "SELECT", column)?;
    }
    Ok(())
}
