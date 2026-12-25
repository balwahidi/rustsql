//! Parts of `CREATE TABLE`, `ALTER TABLE` and `CREATE INDEX`.

use super::*;
use crate::ast::{
    AlterAlgorithm, AlterLock, AlterOption, CreateSource, PrimaryKeyPart, Statement, TableOp,
};
use crate::catalog::{IndexAlgorithm, IndexExtra, legacy_charset, legacy_collation};

pub(super) const ASCII_DEPRECATED: &str = "'ASCII' is deprecated and will be removed in a future release. Please use CHARACTER SET charset_name instead";
pub(super) const BINARY_DEPRECATED: &str = "'BINARY as attribute of a type' is deprecated and will be removed in a future release. Please use a CHARACTER SET clause with _bin collation instead";
pub(super) const NATIONAL_DEPRECATED: &str = "NATIONAL/NCHAR/NVARCHAR implies the character set UTF8MB3, which will be replaced by UTF8MB4 in a future release. Please consider using CHAR(x) CHARACTER SET UTF8MB4 in order to be unambiguous.";
const UTF8MB3_DEPRECATED: &str =
    "'utf8mb3' is deprecated and will be removed in a future release. Please use utf8mb4 instead";
const UTF8_ALIAS: &str = "'utf8' is currently an alias for the character set UTF8MB3, but will be an alias for UTF8MB4 in a future release. Please consider using UTF8MB4 in order to be unambiguous.";
const WIDTH_DEPRECATED: &str =
    "Integer display width is deprecated and will be removed in a future release.";
const ZEROFILL_DEPRECATED: &str = "The ZEROFILL attribute is deprecated and will be removed in a future release. Use the LPAD function to zero-pad numbers, or store the formatted numbers in a CHAR column.";
const FLOAT_DIGITS_DEPRECATED: &str = "Specifying number of digits for floating point data types is deprecated and will be removed in a future release.";
const UNSIGNED_DEPRECATED: &str = "UNSIGNED for decimal and floating point data types is deprecated and support for it will be removed in a future release.";

/// What the parentheses of `CREATE TABLE` hold.
#[derive(Default)]
pub(super) struct TableElements<'a> {
    pub columns: Vec<ColumnDefAst<'a>>,
    pub table_pk: Vec<PrimaryKeyPart<'a>>,
    pub primary_extra: IndexExtra,
    pub table_indexes: Vec<TableIndexAst<'a>>,
    pub foreign_keys: Vec<ForeignKeyAst<'a>>,
    pub check_constraints: Vec<CheckConstraintAst<'a>>,
}

#[derive(Default)]
pub(super) struct TableOptions<'a> {
    pub auto_increment: Option<u64>,
    pub comment: Option<String>,
    charset: Option<(String, Span)>,
    collate: Option<(Cow<'a, str>, Span)>,
    /// An option that only describes MySQL's storage was given.
    storage: bool,
}

/// Warning 3778 about the collation `name`, if it is one of `utf8mb3`.
fn deprecated_collation(name: &str) -> Option<&'static str> {
    Some(match legacy_collation(name)?.0 {
        "utf8mb3_general_ci" => {
            "'utf8mb3_general_ci' is a collation of the deprecated character set UTF8MB3. Please consider using UTF8MB4 with an appropriate collation instead."
        }
        "utf8mb3_unicode_ci" => {
            "'utf8mb3_unicode_ci' is a collation of the deprecated character set UTF8MB3. Please consider using UTF8MB4 with an appropriate collation instead."
        }
        "utf8mb3_bin" => {
            "'utf8mb3_bin' is a collation of the deprecated character set UTF8MB3. Please consider using UTF8MB4 with an appropriate collation instead."
        }
        _ => return None,
    })
}

impl TableOptions<'_> {
    pub(super) fn is_utf8mb4(&self) -> bool {
        let charset = self.charset.as_ref();
        self.collate.is_none() && charset.is_some_and(|(name, _)| name == "utf8mb4")
    }

    /// The table's default collation, and the legacy collation that it stands for.
    pub(super) fn collation(&self) -> Result<(Option<Collation>, Option<&'static str>), SqlError> {
        let charset = self.charset.as_ref().map(|(c, _)| c.as_str());
        if let Some((name, span)) = &self.collate {
            let (coll, of, legacy) = match legacy_collation(name) {
                Some((legacy, of, coll)) => (coll, of, Some(legacy)),
                None => {
                    let coll = Collation::from_name(name)
                        .ok_or_else(|| SqlError::unknown_collation(name, Some(*span)))?;
                    (coll, coll.charset_name(), None)
                }
            };
            if let Some(charset) = charset
                && charset != of
            {
                return Err(SqlError::collation_charset_mismatch(
                    name,
                    charset,
                    Some(*span),
                ));
            }
            return Ok((Some(coll), legacy));
        }
        if charset == Some("binary") {
            return Ok((Some(Collation::Binary), None));
        }
        Ok(
            match charset.and_then(legacy_charset).and_then(legacy_collation) {
                Some((legacy, _, coll)) => (Some(coll), Some(legacy)),
                None => (None, None),
            },
        )
    }
}

/// `UNSIGNED` and `(M,D)` of a `DECIMAL`, `FLOAT` or `DOUBLE`.
#[derive(Default)]
pub(super) struct NumberModifiers {
    /// The column, for errors.
    pub owner: String,
    pub unsigned: bool,
    pub scale: Option<(u8, u8)>,
}

impl NumberModifiers {
    pub(super) fn of(column: &str) -> Self {
        Self {
            owner: column.to_owned(),
            ..Self::default()
        }
    }
}

/// Every table is stored the same way. Like MySQL with `NO_ENGINE_SUBSTITUTION`, which is always
/// on here, any other engine is refused.
fn check_engine(name: &str, span: Span) -> Result<(), SqlError> {
    const UNAVAILABLE: [&str; 8] = [
        "MyISAM",
        "MEMORY",
        "CSV",
        "ARCHIVE",
        "MRG_MYISAM",
        "BLACKHOLE",
        "FEDERATED",
        "NDB",
    ];
    if name.eq_ignore_ascii_case("InnoDB") || name.eq_ignore_ascii_case("RustSQL") {
        Ok(())
    } else if UNAVAILABLE.iter().any(|e| name.eq_ignore_ascii_case(e)) {
        Err(SqlError::unsupported(
            format!("Storage engine '{name}' is not supported"),
            Some(span),
        ))
    } else {
        Err(SqlError::new(
            crate::error::ErrorCategory::Unsupported,
            1286,
            "42000",
            format!("Unknown storage engine '{name}'"),
            Some(span),
        ))
    }
}

fn add_index(index: TableIndexAst<'_>) -> AlterTableAction<'_> {
    AlterTableAction::AddIndex {
        name: index.name,
        key_parts: index.key_parts,
        unique: index.unique,
        kind: index.kind,
        span: index.span,
        extra: index.extra,
    }
}

/// The index of `CREATE TABLE`, `ALTER TABLE` and `CREATE INDEX` after its name.
pub(super) struct KeyDefinition<'a> {
    pub key_parts: Vec<IndexKeyPartAst<'a>>,
    pub extra: IndexExtra,
}

impl<'a> Parser<'a> {
    /// `USING|TYPE {BTREE|HASH}`, if it comes next.
    fn parse_index_using(&mut self, extra: &mut IndexExtra) -> Result<bool, SqlError> {
        if !(self.consume_kw("USING")? || self.consume_kw("TYPE")?) {
            return Ok(false);
        }
        extra.using = Some(if self.consume_kw("BTREE")? {
            IndexAlgorithm::BTree
        } else if self.consume_kw("HASH")? {
            IndexAlgorithm::Hash
        } else {
            return Err(self.unexpected_token("BTREE or HASH"));
        });
        Ok(true)
    }

    /// `[USING x] (key parts) [index options]`, after a `using` that came before. A full-text index
    /// has no `USING`, and no order.
    pub(super) fn parse_key_definition(
        &mut self,
        kind: IndexKind,
        using: Option<IndexAlgorithm>,
    ) -> Result<KeyDefinition<'a>, SqlError> {
        let mut extra = IndexExtra {
            using,
            ..IndexExtra::default()
        };
        let has_order = kind != IndexKind::Fulltext;
        if has_order {
            self.parse_index_using(&mut extra)?;
        }
        let mut ordered = None;
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let mut key_parts = Vec::with_capacity(2);
        loop {
            key_parts.push(self.parse_key_part()?);
            let span = self.current.span;
            if self.consume_kw("DESC")? {
                if key_parts.len() <= 64 {
                    extra.descending |= 1 << (key_parts.len() - 1);
                }
                ordered = Some(span);
            } else if self.consume_kw("ASC")? {
                ordered = Some(span);
            }
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        loop {
            if has_order && self.parse_index_using(&mut extra)? {
            } else if self.consume_kw("VISIBLE")? {
                extra.invisible = false;
            } else if self.consume_kw("INVISIBLE")? {
                extra.invisible = true;
            } else if self.consume_kw("COMMENT")? {
                let token = self.expect_kind("index comment string", |k| {
                    matches!(k, TokenKind::StrLit(_))
                })?;
                if let TokenKind::StrLit(text) = token.kind {
                    extra.comment = text.into_owned();
                }
            } else if self.consume_kw("KEY_BLOCK_SIZE")? {
                self.parse_option_value()?;
            } else {
                break;
            }
        }
        if ordered.is_some() && (!has_order || extra.using == Some(IndexAlgorithm::Hash)) {
            return Err(SqlError::incorrect_usage(
                "spatial/fulltext/hash index",
                "explicit index order",
                ordered,
            ));
        }
        Ok(KeyDefinition { key_parts, extra })
    }

    /// `column`, `column(length)` or `(expression)`.
    fn parse_key_part(&mut self) -> Result<IndexKeyPartAst<'a>, SqlError> {
        if matches!(self.current.kind, TokenKind::LParen) {
            let open = self.advance()?;
            let expr_start = self.current.span.start;
            self.enter_nesting(open.span)?;
            let expr_res = self.parse_expr();
            self.leave_nesting();
            let expr = expr_res?;
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let expr_sql = match self.stored_text(expr_start, close.span.start) {
                Cow::Borrowed(text) => Cow::Borrowed(text.trim()),
                Cow::Owned(text) => Cow::Owned(text.trim().to_owned()),
            };
            return Ok(IndexKeyPartAst::Expr {
                expr,
                expr_sql,
                span: open.span,
            });
        }
        let ident = self.parse_ident()?;
        let prefix_len = if matches!(self.current.kind, TokenKind::LParen) {
            self.advance()?;
            let tok = self.expect_kind("prefix length integer", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(n) = tok.kind else {
                unreachable!();
            };
            if n == 0 {
                return Err(SqlError::empty_key_part(ident.name.as_ref(), tok.span));
            }
            if n > u128::from(u32::MAX) {
                return Err(SqlError::wrong_sub_part_key(Some(tok.span)));
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            Some(n as u32)
        } else {
            None
        };
        Ok(IndexKeyPartAst::Column { ident, prefix_len })
    }

    /// The columns and options of a primary key.
    fn parse_primary_key(&mut self) -> Result<(Vec<PrimaryKeyPart<'a>>, IndexExtra), SqlError> {
        let KeyDefinition { key_parts, extra } =
            self.parse_key_definition(IndexKind::BTree, None)?;
        let columns = key_parts
            .into_iter()
            .map(|part| match part {
                IndexKeyPartAst::Column { ident, prefix_len } => Ok(PrimaryKeyPart {
                    name: ident,
                    prefix_len,
                }),
                IndexKeyPartAst::Expr { span, .. } => Err(SqlError::functional_primary_key(span)),
            })
            .collect::<Result<_, _>>()?;
        if extra.invisible {
            return Err(SqlError::invisible_primary_key());
        }
        Ok((columns, extra))
    }

    /// `MATCH {FULL | PARTIAL | SIMPLE}` of a foreign key, which changes nothing.
    pub(super) fn parse_foreign_key_match(&mut self) -> Result<(), SqlError> {
        if self.consume_kw("MATCH")?
            && !(self.consume_kw("FULL")?
                || self.consume_kw("PARTIAL")?
                || self.consume_kw("SIMPLE")?)
        {
            return Err(self.unexpected_token("FULL, PARTIAL or SIMPLE"));
        }
        Ok(())
    }

    /// The definition of a column that did not exist. MySQL reads the `REFERENCES` at its end and
    /// makes no foreign key.
    fn parse_new_column(&mut self) -> Result<ColumnDefAst<'a>, SqlError> {
        let column = self.parse_column_def()?;
        if self.consume_kw("REFERENCES")? {
            self.parse_qualified_table()?;
            if matches!(self.current.kind, TokenKind::LParen) {
                self.parse_ident_list_parens()?;
            }
            self.parse_foreign_key_match()?;
            self.parse_fk_referential_actions()?;
        }
        Ok(column)
    }

    /// `[ON DELETE action] [ON UPDATE action]` in either order, each at most once.
    pub(super) fn parse_fk_referential_actions(
        &mut self,
    ) -> Result<(OnDeleteAction, OnDeleteAction), SqlError> {
        let (mut on_delete, mut on_update) = (None, None);
        while self.is_kw("ON") {
            self.expect_kw("ON")?;
            let slot = if on_delete.is_none() && self.consume_kw("DELETE")? {
                &mut on_delete
            } else if on_update.is_none() && self.consume_kw("UPDATE")? {
                &mut on_update
            } else {
                return Err(self.unexpected_token("DELETE or UPDATE"));
            };
            *slot = Some(if self.consume_kw("RESTRICT")? {
                OnDeleteAction::Restrict
            } else if self.consume_kw("CASCADE")? {
                OnDeleteAction::Cascade
            } else if self.consume_kw("NO")? {
                self.expect_kw("ACTION")?;
                OnDeleteAction::NoAction
            } else if !self.consume_kw("SET")? {
                return Err(self.unexpected_token("RESTRICT, CASCADE, NO ACTION or SET"));
            } else if self.consume_kw("NULL")? {
                OnDeleteAction::SetNull
            } else {
                self.expect_kw("DEFAULT")?;
                OnDeleteAction::SetDefault
            });
        }
        let or_default = |action: Option<_>| action.unwrap_or(OnDeleteAction::Restrict);
        Ok((or_default(on_delete), or_default(on_update)))
    }

    /// Whether an index that is not a primary key comes next; after `CONSTRAINT` only `UNIQUE`.
    fn starts_index_definition(&mut self, constraint: bool) -> Result<bool, SqlError> {
        if constraint && self.is_kw("FULLTEXT") {
            return Err(SqlError::incorrect_usage(
                "CONSTRAINT",
                "FULLTEXT",
                Some(self.current.span),
            ));
        }
        Ok(self.is_kw("UNIQUE")
            || self.is_kw("FULLTEXT")
            || (!constraint && (self.is_kw("INDEX") || self.is_kw("KEY"))))
    }

    /// `[UNIQUE | FULLTEXT] [INDEX | KEY] [name] (key parts) [options]`.
    fn parse_index_definition(
        &mut self,
        cname: Option<Ident<'a>>,
        span: Span,
    ) -> Result<TableIndexAst<'a>, SqlError> {
        let unique = self.consume_kw("UNIQUE")?;
        let fulltext = self.consume_kw("FULLTEXT")?;
        if unique && fulltext {
            return Err(SqlError::incorrect_usage("UNIQUE", "FULLTEXT", Some(span)));
        }
        if fulltext && self.is_kw("UNIQUE") {
            return Err(SqlError::incorrect_usage(
                "FULLTEXT",
                "UNIQUE",
                Some(self.current.span),
            ));
        }
        let _ = self.consume_kw("INDEX")? || self.consume_kw("KEY")?;
        let name = if matches!(self.current.kind, TokenKind::LParen)
            || self.is_kw("USING")
            || self.is_kw("TYPE")
        {
            cname
        } else {
            Some(self.parse_ident()?)
        };
        let kind = if fulltext {
            IndexKind::Fulltext
        } else {
            IndexKind::BTree
        };
        let key = self.parse_key_definition(kind, None)?;
        Ok(TableIndexAst {
            name,
            key_parts: key.key_parts,
            unique,
            kind,
            span,
            extra: key.extra,
        })
    }

    /// `PRIMARY KEY ...` after `ADD [CONSTRAINT [name]]`.
    fn parse_add_primary_key(&mut self) -> Result<AlterTableAction<'a>, SqlError> {
        let span = self.expect_kw("PRIMARY")?;
        self.expect_kw("KEY")?;
        let (columns, extra) = self.parse_primary_key()?;
        Ok(AlterTableAction::AddPrimaryKey {
            columns,
            span,
            extra,
        })
    }

    /// One column, key or constraint of a table definition.
    pub(super) fn parse_table_element(
        &mut self,
        into: &mut TableElements<'a>,
    ) -> Result<(), SqlError> {
        let start_span = self.current.span;
        let constraint = self.consume_kw("CONSTRAINT")?;
        let cname = if constraint
            && !["FOREIGN", "PRIMARY", "UNIQUE", "CHECK"]
                .iter()
                .any(|kw| self.is_kw(kw))
        {
            Some(self.parse_ident()?)
        } else {
            None
        };
        if self.is_kw("FOREIGN") {
            let key = self.parse_table_foreign_key_after_name(cname, start_span)?;
            into.foreign_keys.push(key);
        } else if self.is_kw("CHECK") {
            let check = self.parse_check_constraint(cname, None, start_span)?;
            into.check_constraints.push(check);
        } else if self.is_kw("PRIMARY") {
            let span = self.advance()?.span;
            self.expect_kw("KEY")?;
            let (columns, extra) = self.parse_primary_key()?;
            if !into.table_pk.is_empty() {
                return Err(SqlError::multiple_primary_keys(Some(span)));
            }
            into.table_pk = columns;
            into.primary_extra = extra;
        } else if self.starts_index_definition(constraint)? {
            into.table_indexes
                .push(self.parse_index_definition(cname, start_span)?);
        } else if constraint {
            return Err(self.unexpected_token("FOREIGN KEY, CHECK, PRIMARY KEY, or UNIQUE"));
        } else {
            into.columns.push(self.parse_new_column()?);
        }
        Ok(())
    }

    /// The value of a table or index option.
    fn parse_option_value(&mut self) -> Result<(), SqlError> {
        if matches!(self.current.kind, TokenKind::Eq) {
            self.advance()?;
        }
        let value = |k: &TokenKind<'_>| {
            matches!(
                k,
                TokenKind::IntLit(_) | TokenKind::Word(_) | TokenKind::StrLit(_)
            )
        };
        self.expect_kind("option value", value)?;
        Ok(())
    }

    /// Reads one table option into `into`, if one comes next.
    pub(super) fn parse_table_option(
        &mut self,
        into: &mut TableOptions<'a>,
    ) -> Result<bool, SqlError> {
        // Options that describe MySQL's storage and change no result.
        const STORAGE: [&str; 21] = [
            "ROW_FORMAT",
            "STATS_PERSISTENT",
            "STATS_AUTO_RECALC",
            "STATS_SAMPLE_PAGES",
            "PACK_KEYS",
            "CHECKSUM",
            "TABLE_CHECKSUM",
            "DELAY_KEY_WRITE",
            "AVG_ROW_LENGTH",
            "MAX_ROWS",
            "MIN_ROWS",
            "KEY_BLOCK_SIZE",
            "INSERT_METHOD",
            "PASSWORD",
            "CONNECTION",
            "COMPRESSION",
            "ENCRYPTION",
            "AUTOEXTEND_SIZE",
            "SECONDARY_ENGINE_ATTRIBUTE",
            "ENGINE_ATTRIBUTE",
            "TABLESPACE",
        ];
        if self.consume_kw("AUTO_INCREMENT")? {
            if matches!(self.current.kind, TokenKind::Eq) {
                self.advance()?;
            }
            let tok = self.expect_kind("non-negative integer AUTO_INCREMENT value", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(raw) = tok.kind else {
                unreachable!();
            };
            into.auto_increment = Some(u64::try_from(raw).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("AUTO_INCREMENT value out of range: {raw}"),
                    Some(tok.span),
                )
            })?);
        } else if self.consume_kw("ENGINE")? {
            if matches!(self.current.kind, TokenKind::Eq) {
                self.advance()?;
            }
            let (engine, span) = self.parse_word_or_str("storage engine name")?;
            check_engine(&engine, span)?;
            into.storage = true;
        } else if self.consume_kw("COMMENT")? {
            if matches!(self.current.kind, TokenKind::Eq) {
                self.advance()?;
            }
            let tok = self.expect_kind("table comment string literal", |k| {
                matches!(k, TokenKind::StrLit(_))
            })?;
            if let TokenKind::StrLit(text) = tok.kind {
                into.comment = Some(text.into_owned());
            }
        } else if STORAGE.iter().any(|option| self.is_kw(option)) {
            let tablespace = self.is_kw("TABLESPACE");
            self.advance()?;
            self.parse_option_value()?;
            if tablespace && self.consume_kw("STORAGE")? {
                self.parse_option_value()?;
            }
            into.storage = true;
        } else if (self.is_kw("DATA") || self.is_kw("INDEX"))
            && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("DIRECTORY"))
        {
            self.advance()?;
            self.advance()?;
            self.parse_option_value()?;
            into.storage = true;
        } else {
            let had_default = self.consume_kw("DEFAULT")?;
            if self.is_kw("CHARACTER") || self.is_kw("CHARSET") || self.is_kw("CHAR") {
                if !self.consume_kw("CHARSET")? {
                    self.advance()?;
                    self.expect_kw("SET")?;
                }
                if matches!(self.current.kind, TokenKind::Eq) {
                    self.advance()?;
                }
                let (cs, span) = self.parse_word_or_str("character set name")?;
                into.charset = Some((self.check_charset(&cs, span)?, span));
            } else if self.consume_kw("COLLATE")? {
                if matches!(self.current.kind, TokenKind::Eq) {
                    self.advance()?;
                }
                let (name, span) = self.parse_word_or_str("collation name")?;
                self.warn_of_collation(&name);
                into.collate = Some((name, span));
            } else if had_default {
                return Err(self.unexpected_token("CHARACTER SET, CHARSET, or COLLATE"));
            } else {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The character set `name`, in lower case.
    pub(super) fn check_charset(&mut self, name: &str, span: Span) -> Result<String, SqlError> {
        let mut lower = name.to_ascii_lowercase();
        if lower == "utf8" {
            self.ddl_warnings.push((3719, UTF8_ALIAS));
            "utf8mb3".clone_into(&mut lower);
        } else if lower == "utf8mb3" {
            self.ddl_warnings.push((1287, UTF8MB3_DEPRECATED));
        } else if !["utf8mb4", "binary", "ascii", "latin1"].contains(&lower.as_str()) {
            return Err(SqlError::unknown_charset(name, Some(span)));
        }
        Ok(lower)
    }

    pub(super) fn warn_of_collation(&mut self, name: &str) {
        let warning = deprecated_collation(name).map(|text| (3778, text));
        self.ddl_warnings.extend(warning);
    }

    /// Whether a query comes next in parentheses, not a list of columns.
    pub(super) fn starts_query_in_parens(&mut self) -> Result<bool, SqlError> {
        Ok(matches!(self.peek()?.kind, TokenKind::LParen)
            || matches!(self.peek()?.kind, TokenKind::Word(w)
                if ["SELECT", "WITH", "VALUES", "TABLE"].iter().any(|kw| w.eq_ignore_ascii_case(kw))))
    }

    /// `[IGNORE | REPLACE] [AS] query` at the end of `CREATE TABLE`.
    pub(super) fn parse_create_source(
        &mut self,
    ) -> Result<Option<Box<CreateSource<'a>>>, SqlError> {
        let mode = if self.consume_kw("IGNORE")? {
            InsertMode::Ignore
        } else if self.consume_kw("REPLACE")? {
            InsertMode::Replace
        } else {
            InsertMode::Normal
        };
        let explicit = self.consume_kw("AS")? || mode != InsertMode::Normal;
        let query = matches!(self.current.kind, TokenKind::LParen)
            || ["SELECT", "WITH", "VALUES", "TABLE"]
                .iter()
                .any(|kw| self.is_kw(kw));
        if !query {
            return if explicit {
                Err(self.unexpected_token("SELECT"))
            } else {
                Ok(None)
            };
        }
        let query = self.parse_main_query()?;
        Ok(Some(Box::new(CreateSource { mode, query })))
    }

    /// `ADD [COLUMN] (definitions)`, if that comes after `ADD`.
    pub(super) fn parse_add_column_list(
        &mut self,
        actions: &mut Vec<AlterTableAction<'a>>,
    ) -> Result<bool, SqlError> {
        if self.is_kw("COLUMN") && matches!(self.peek()?.kind, TokenKind::LParen) {
            self.advance()?;
        }
        if !matches!(self.current.kind, TokenKind::LParen) {
            return Ok(false);
        }
        self.advance()?;
        let mut elements = TableElements::default();
        loop {
            self.parse_table_element(&mut elements)?;
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        actions.extend(
            elements
                .columns
                .into_iter()
                .map(AlterTableAction::AddColumn),
        );
        if let Some(first) = elements.table_pk.first() {
            let span = first.name.span;
            actions.push(AlterTableAction::AddPrimaryKey {
                columns: elements.table_pk,
                span,
                extra: elements.primary_extra,
            });
        }
        actions.extend(elements.table_indexes.into_iter().map(add_index));
        actions.extend(
            elements
                .foreign_keys
                .into_iter()
                .map(AlterTableAction::AddForeignKey),
        );
        actions.extend(
            elements
                .check_constraints
                .into_iter()
                .map(AlterTableAction::AddCheck),
        );
        Ok(true)
    }

    /// One column, key or constraint after `ADD`.
    pub(super) fn parse_alter_add(
        &mut self,
        actions: &mut Vec<AlterTableAction<'a>>,
    ) -> Result<(), SqlError> {
        let start_span = self.current.span;
        let constraint = self.consume_kw("CONSTRAINT")?;
        let cname = if constraint
            && !["FOREIGN", "PRIMARY", "UNIQUE", "CHECK"]
                .iter()
                .any(|kw| self.is_kw(kw))
        {
            Some(self.parse_ident()?)
        } else {
            None
        };
        let action = if self.is_kw("PRIMARY") {
            self.parse_add_primary_key()?
        } else if self.is_kw("FOREIGN") {
            AlterTableAction::AddForeignKey(
                self.parse_table_foreign_key_after_name(cname, start_span)?,
            )
        } else if self.is_kw("CHECK") {
            AlterTableAction::AddCheck(self.parse_check_constraint(cname, None, start_span)?)
        } else if self.starts_index_definition(constraint)? {
            add_index(self.parse_index_definition(cname, start_span)?)
        } else if constraint {
            return Err(self.unexpected_token("FOREIGN KEY, CHECK, PRIMARY KEY, or UNIQUE"));
        } else {
            let _ = self.consume_kw("COLUMN")?;
            let column = self.parse_new_column()?;
            let name = column.name.clone();
            actions.push(AlterTableAction::AddColumn(column));
            if self.consume_kw("FIRST")? {
                AlterTableAction::MoveColumn { name, after: None }
            } else if self.consume_kw("AFTER")? {
                let after = Some(self.parse_ident()?);
                AlterTableAction::MoveColumn { name, after }
            } else {
                return Ok(());
            }
        };
        actions.push(action);
        Ok(())
    }

    /// `{CHECK | OPTIMIZE | REPAIR | CHECKSUM} [LOCAL] TABLE name, ... [options]`.
    pub(super) fn parse_table_maintenance(&mut self) -> Result<Statement<'a>, SqlError> {
        let op = if self.consume_kw("CHECK")? {
            TableOp::Check
        } else if self.consume_kw("OPTIMIZE")? {
            TableOp::Optimize
        } else if self.consume_kw("REPAIR")? {
            TableOp::Repair
        } else {
            self.expect_kw("CHECKSUM")?;
            TableOp::Checksum
        };
        let _ = self.consume_kw("LOCAL")? || self.consume_kw("NO_WRITE_TO_BINLOG")?;
        if !self.consume_kw("TABLES")? {
            self.expect_kw("TABLE")?;
        }
        let mut tables = vec![self.parse_qualified_table()?];
        while matches!(self.current.kind, TokenKind::Comma) {
            self.advance()?;
            tables.push(self.parse_qualified_table()?);
        }
        // Every check is a full one, so the depth options change nothing.
        while [
            "QUICK", "FAST", "MEDIUM", "EXTENDED", "CHANGED", "USE_FRM", "FOR", "UPGRADE",
        ]
        .iter()
        .any(|kw| self.is_kw(kw))
        {
            self.advance()?;
        }
        Ok(Statement::TableMaintenance { op, tables })
    }

    /// `ALGORITHM`, `LOCK`, if one comes next.
    pub(super) fn parse_algorithm_and_lock(
        &mut self,
    ) -> Result<(AlterAlgorithm, AlterLock), SqlError> {
        let mut algorithm = AlterAlgorithm::Default;
        let mut lock = AlterLock::Default;
        while let Some(option) = self.parse_algorithm_or_lock()? {
            match option {
                AlterOption::Algorithm(value) => algorithm = value,
                AlterOption::Lock(value) => lock = value,
                _ => {}
            }
        }
        Ok((algorithm, lock))
    }

    pub(super) fn parse_algorithm_or_lock(&mut self) -> Result<Option<AlterOption<'a>>, SqlError> {
        let algorithm = self.is_kw("ALGORITHM");
        if !algorithm && !self.is_kw("LOCK") {
            return Ok(None);
        }
        self.advance()?;
        if matches!(self.current.kind, TokenKind::Eq) {
            self.advance()?;
        }
        let (value, span) = self.parse_word_or_str("ALGORITHM or LOCK value")?;
        let value = value.to_ascii_uppercase();
        let option = if algorithm {
            AlterOption::Algorithm(match value.as_str() {
                "DEFAULT" => AlterAlgorithm::Default,
                "INSTANT" => AlterAlgorithm::Instant,
                "INPLACE" => AlterAlgorithm::Inplace,
                "COPY" => AlterAlgorithm::Copy,
                _ => {
                    return Err(SqlError::new(
                        crate::error::ErrorCategory::Unsupported,
                        1800,
                        "HY000",
                        format!("Unknown ALGORITHM '{value}'"),
                        Some(span),
                    ));
                }
            })
        } else {
            AlterOption::Lock(match value.as_str() {
                "DEFAULT" => AlterLock::Default,
                "NONE" => AlterLock::None,
                "SHARED" => AlterLock::Shared,
                "EXCLUSIVE" => AlterLock::Exclusive,
                _ => {
                    return Err(SqlError::new(
                        crate::error::ErrorCategory::Unsupported,
                        1801,
                        "HY000",
                        format!("Unknown LOCK type '{value}'"),
                        Some(span),
                    ));
                }
            })
        };
        Ok(Some(option))
    }

    /// Table options, `CONVERT TO`, `FORCE`, `ORDER BY`, `ALGORITHM` and `LOCK`, if one comes
    /// next in `ALTER TABLE`.
    pub(super) fn parse_alter_option(
        &mut self,
    ) -> Result<Option<Vec<AlterTableAction<'a>>>, SqlError> {
        let option = AlterTableAction::Option;
        if self.consume_kw("FORCE")? {
            return Ok(Some(vec![option(AlterOption::Rebuild)]));
        }
        if let Some(found) = self.parse_algorithm_or_lock()? {
            return Ok(Some(vec![option(found)]));
        }
        if self.consume_kw("ORDER")? {
            self.expect_kw("BY")?;
            let mut keys = Vec::new();
            loop {
                let name = self.parse_ident()?;
                let descending = self.consume_kw("DESC")?;
                if !descending {
                    self.consume_kw("ASC")?;
                }
                keys.push((name, descending));
                // A comma may also start the next action.
                if matches!(self.current.kind, TokenKind::Comma)
                    && !matches!(self.peek()?.kind, TokenKind::Word(w)
                        if ["ADD", "DROP", "MODIFY", "CHANGE", "RENAME", "ALTER"]
                            .iter()
                            .any(|kw| w.eq_ignore_ascii_case(kw)))
                {
                    self.advance()?;
                } else {
                    break;
                }
            }
            return Ok(Some(vec![option(AlterOption::OrderBy(keys))]));
        }
        if self.consume_kw("CONVERT")? {
            self.expect_kw("TO")?;
            if !self.consume_kw("CHARSET")? {
                self.expect_kw("CHARACTER")?;
                self.expect_kw("SET")?;
            }
            let (cs, span) = self.parse_word_or_str("character set name")?;
            let mut options = TableOptions {
                charset: Some((self.check_charset(&cs, span)?, span)),
                ..TableOptions::default()
            };
            if self.consume_kw("COLLATE")? {
                if matches!(self.current.kind, TokenKind::Eq) {
                    self.advance()?;
                }
                let (name, span) = self.parse_word_or_str("collation name")?;
                self.warn_of_collation(&name);
                options.collate = Some((name, span));
            }
            let (collation, legacy) = options.collation()?;
            return Ok(Some(vec![AlterTableAction::ConvertToCharset {
                collation: collation.unwrap_or(Collation::Utf8mb4Bin),
                legacy,
            }]));
        }
        let mut options = TableOptions::default();
        if !self.parse_table_option(&mut options)? {
            return Ok(None);
        }
        while self.parse_table_option(&mut options)? {}
        let mut actions = Vec::new();
        if let Some(value) = options.auto_increment {
            actions.push(option(AlterOption::AutoIncrement(value)));
        }
        if let Some(comment) = options.comment.clone() {
            actions.push(option(AlterOption::Comment(comment)));
        }
        if options.charset.is_some() || options.collate.is_some() {
            let (collation, legacy) = options.collation()?;
            actions.push(AlterTableAction::SetDefaultCollation(
                collation.unwrap_or(Collation::Utf8mb4Bin),
                legacy,
            ));
        }
        if options.storage {
            actions.push(option(AlterOption::Storage));
        }
        Ok(Some(actions))
    }

    /// Whether the type is one that MySQL stores as `utf8mb3`.
    pub(super) fn is_national_type(&mut self) -> Result<bool, SqlError> {
        Ok(self.is_kw("NATIONAL") || self.is_kw("NCHAR") || self.is_kw("NVARCHAR"))
    }

    /// The name of the column type that comes next, with synonyms replaced.
    pub(super) fn parse_type_word(&mut self) -> Result<&'static str, SqlError> {
        const NAMES: [(&str, &str); 52] = [
            ("INT", "INT"),
            ("INTEGER", "INT"),
            ("INT4", "INT"),
            ("TINYINT", "TINYINT"),
            ("INT1", "TINYINT"),
            ("SMALLINT", "SMALLINT"),
            ("INT2", "SMALLINT"),
            ("MEDIUMINT", "MEDIUMINT"),
            ("MIDDLEINT", "MEDIUMINT"),
            ("INT3", "MEDIUMINT"),
            ("BIGINT", "BIGINT"),
            ("INT8", "BIGINT"),
            ("BOOL", "BOOL"),
            ("BOOLEAN", "BOOL"),
            ("FLOAT", "FLOAT"),
            ("FLOAT4", "FLOAT"),
            ("DOUBLE", "DOUBLE"),
            ("REAL", "DOUBLE"),
            ("FLOAT8", "DOUBLE"),
            ("DECIMAL", "DECIMAL"),
            ("DEC", "DECIMAL"),
            ("NUMERIC", "DECIMAL"),
            ("FIXED", "DECIMAL"),
            ("CHAR", "CHAR"),
            ("CHARACTER", "CHAR"),
            ("NCHAR", "CHAR"),
            ("VARCHAR", "VARCHAR"),
            ("VARCHARACTER", "VARCHAR"),
            ("NVARCHAR", "VARCHAR"),
            ("DATE", "DATE"),
            ("DATETIME", "DATETIME"),
            ("TIMESTAMP", "TIMESTAMP"),
            ("TIME", "TIME"),
            ("YEAR", "YEAR"),
            ("BIT", "BIT"),
            ("ENUM", "ENUM"),
            ("SET", "SET"),
            ("TEXT", "TEXT"),
            ("TINYTEXT", "TINYTEXT"),
            ("MEDIUMTEXT", "MEDIUMTEXT"),
            ("LONGTEXT", "LONGTEXT"),
            ("JSON", "JSON"),
            ("BLOB", "BLOB"),
            ("TINYBLOB", "TINYBLOB"),
            ("MEDIUMBLOB", "MEDIUMBLOB"),
            ("LONGBLOB", "LONGBLOB"),
            ("VARBINARY", "VARBINARY"),
            ("BINARY", "BINARY"),
            ("LONG", "MEDIUMTEXT"),
            ("NATIONAL", "CHAR"),
            ("SERIAL", ""),
            ("", ""),
        ];
        let Some((word, mut name)) = NAMES.into_iter().find(|(word, _)| self.is_kw(word)) else {
            return Ok("");
        };
        self.advance()?;
        match word {
            "DOUBLE" => {
                self.consume_kw("PRECISION")?;
            }
            "REAL" if self.real_as_float => name = "FLOAT",
            "LONG" => {
                if self.consume_kw("VARBINARY")? {
                    name = "MEDIUMBLOB";
                } else if !self.consume_kw("VARCHAR")?
                    && (self.is_kw("CHAR") || self.is_kw("CHARACTER"))
                    && matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("VARYING"))
                {
                    self.advance()?;
                    self.advance()?;
                }
            }
            "NATIONAL" => {
                if self.consume_kw("VARCHAR")? || self.consume_kw("VARCHARACTER")? {
                    name = "VARCHAR";
                } else {
                    if !self.consume_kw("CHARACTER")? {
                        self.expect_kw("CHAR")?;
                    }
                    if self.consume_kw("VARYING")? {
                        name = "VARCHAR";
                    }
                }
            }
            "CHAR" | "CHARACTER" | "NCHAR"
                if self.consume_kw("VARYING")?
                    || (word == "NCHAR" && self.consume_kw("VARCHAR")?) =>
            {
                name = "VARCHAR";
            }
            _ => {}
        }
        Ok(name)
    }

    /// Integer display width, `UNSIGNED` and `ZEROFILL`.
    pub(super) fn parse_int_options(&mut self) -> Result<(Option<u8>, bool, bool), SqlError> {
        let width = self.consume_optional_display_width()?;
        if width.is_some() {
            self.ddl_warnings.push((1681, WIDTH_DEPRECATED));
        }
        let (unsigned, zerofill) = self.parse_int_modifiers()?;
        if zerofill {
            self.ddl_warnings.push((1681, ZEROFILL_DEPRECATED));
        }
        Ok((width, unsigned, zerofill))
    }

    /// The `D` of `FLOAT(M,D)` or `DOUBLE(M,D)`, from the comma on.
    pub(super) fn parse_float_scale(&mut self, m: u128, span: Span) -> Result<(u8, u8), SqlError> {
        self.expect_kind("','", |k| matches!(k, TokenKind::Comma))?;
        let token = self.expect_kind("scale", |k| matches!(k, TokenKind::IntLit(_)))?;
        let TokenKind::IntLit(d) = token.kind else {
            unreachable!();
        };
        if m == 0 || m > 255 {
            return Err(SqlError::syntax(
                format!("Display width out of range for column: {m} (expected 1..=255)"),
                Some(span),
            ));
        }
        if d > m || d > 30 {
            return Err(SqlError::syntax(
                format!("Invalid scale ({m},{d}); expected D <= M and D <= 30"),
                Some(token.span),
            ));
        }
        self.ddl_warnings.push((1681, FLOAT_DIGITS_DEPRECATED));
        Ok((m as u8, d as u8))
    }

    /// `UNSIGNED` and `ZEROFILL` after a `DECIMAL`, `FLOAT` or `DOUBLE`.
    pub(super) fn parse_number_modifiers(
        &mut self,
        number: &mut NumberModifiers,
    ) -> Result<(), SqlError> {
        let (unsigned, zerofill) = self.parse_int_modifiers()?;
        if zerofill {
            // MySQL pads these to their display width, which is not done here.
            return Err(SqlError::unsupported(
                "ZEROFILL is only supported on integer columns",
                None,
            ));
        }
        if unsigned {
            self.ddl_warnings.push((1681, UNSIGNED_DEPRECATED));
        }
        number.unsigned = unsigned;
        Ok(())
    }

    /// `[COLUMN] name {SET DEFAULT value | DROP DEFAULT | SET {VISIBLE | INVISIBLE}}` after
    /// `ALTER`.
    pub(super) fn parse_alter_column_default(&mut self) -> Result<AlterTableAction<'a>, SqlError> {
        let _ = self.consume_kw("COLUMN")?;
        let name = self.parse_ident()?;
        let mut default = None;
        let mut default_expr = None;
        if self.consume_kw("DROP")? {
            self.expect_kw("DEFAULT")?;
        } else {
            self.expect_kw("SET")?;
            let visible = self.consume_kw("VISIBLE")?;
            if visible || self.consume_kw("INVISIBLE")? {
                return Ok(AlterTableAction::SetColumnVisibility { name, visible });
            }
            self.expect_kw("DEFAULT")?;
            if matches!(self.current.kind, TokenKind::LParen) {
                default_expr = Some(self.parse_default_expr()?);
            } else {
                default = Some(self.parse_default_literal()?);
            }
        }
        Ok(AlterTableAction::AlterColumnDefault {
            name,
            default,
            default_expr,
        })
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
