//! Parts of `CREATE TABLE` and `ALTER TABLE`.

use super::*;

impl<'a> Parser<'a> {
    /// `PRIMARY KEY (columns)` after `ADD [CONSTRAINT [name]]`.
    pub(super) fn parse_add_primary_key(&mut self) -> Result<AlterTableAction<'a>, SqlError> {
        let span = self.expect_kw("PRIMARY")?;
        self.expect_kw("KEY")?;
        let columns = self.parse_ident_list_parens()?;
        Ok(AlterTableAction::AddPrimaryKey { columns, span })
    }

    /// `[COLUMN] name {SET DEFAULT value | DROP DEFAULT}` after `ALTER`.
    pub(super) fn parse_alter_column_default(&mut self) -> Result<AlterTableAction<'a>, SqlError> {
        let _ = self.consume_kw("COLUMN")?;
        let name = self.parse_ident()?;
        let default = if self.consume_kw("DROP")? {
            self.expect_kw("DEFAULT")?;
            None
        } else {
            self.expect_kw("SET")?;
            self.expect_kw("DEFAULT")?;
            Some(self.parse_expr()?)
        };
        Ok(AlterTableAction::AlterColumnDefault { name, default })
    }

    /// `(expr)` after `DEFAULT`.
    pub(super) fn parse_default_expr(&mut self) -> Result<Box<DefaultExprAst<'a>>, SqlError> {
        let open = self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let start = self.current.span.start;
        self.enter_nesting(open.span)?;
        let expr = self.parse_expr();
        self.leave_nesting();
        let expr = expr?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        let sql = match self.stored_text(start, close.span.start) {
            Cow::Borrowed(text) => Cow::Borrowed(text.trim()),
            Cow::Owned(text) => Cow::Owned(text.trim().to_owned()),
        };
        Ok(Box::new(DefaultExprAst { expr, sql }))
    }

    /// `UPDATE CURRENT_TIMESTAMP[(fsp)]` after `ON`; returns the precision.
    pub(super) fn parse_on_update_now(&mut self) -> Result<u8, SqlError> {
        self.expect_kw("UPDATE")?;
        let now = self.consume_kw("CURRENT_TIMESTAMP")?
            || self.consume_kw("NOW")?
            || self.consume_kw("LOCALTIMESTAMP")?
            || self.consume_kw("LOCALTIME")?;
        if !now {
            return Err(self.unexpected_token("CURRENT_TIMESTAMP"));
        }
        let mut fsp = 0;
        if matches!(self.current.kind, TokenKind::LParen) {
            self.advance()?;
            if !matches!(self.current.kind, TokenKind::RParen) {
                let span = self.current.span;
                fsp = self.parse_usize_lit("fractional seconds precision")?;
                if fsp > 6 {
                    return Err(SqlError::syntax("Too-big precision specified", Some(span)));
                }
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        }
        Ok(fsp as u8)
    }

    /// `LIKE other` or `(LIKE other)` after `CREATE TABLE name`.
    pub(super) fn parse_create_table_like(
        &mut self,
    ) -> Result<Option<QualifiedTable<'a>>, SqlError> {
        let bracketed = matches!(self.current.kind, TokenKind::LParen)
            && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("LIKE"));
        if bracketed {
            self.advance()?;
        }
        if !self.consume_kw("LIKE")? {
            return Ok(None);
        }
        let source = self.parse_qualified_table()?;
        if bracketed {
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        }
        Ok(Some(source))
    }
}
