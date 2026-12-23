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
