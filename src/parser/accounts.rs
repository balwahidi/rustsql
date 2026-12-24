//! `CREATE USER`, `ALTER USER`, `GRANT` and the other statements about accounts.

use std::borrow::Cow;

use super::Parser;
use crate::ast::{
    AccountOptions, AccountStmt, GrantTarget, PasswordExpiry, PrivilegeItem, PrivilegeKind,
    RequireTls, Statement, UserAuth, UserSpec,
};
use crate::error::{Span, SqlError};
use crate::lexer::TokenKind;

/// The only password method there is.
const PLUGIN: &str = "caching_sha2_password";

fn statement(stmt: AccountStmt<'_>) -> Statement<'_> {
    Statement::Account(Box::new(stmt))
}

impl<'a> Parser<'a> {
    fn parse_user_part(&mut self, expected: &str) -> Result<(Cow<'a, str>, Span), SqlError> {
        if !matches!(
            self.current.kind,
            TokenKind::StrLit(_) | TokenKind::QuotedIdent(_) | TokenKind::Word(_)
        ) {
            return Err(self.unexpected_token(expected));
        }
        let tok = self.advance()?;
        Ok(match tok.kind {
            TokenKind::StrLit(s) | TokenKind::QuotedIdent(s) => (s, tok.span),
            TokenKind::Word(w) => (Cow::Borrowed(w), tok.span),
            _ => unreachable!(),
        })
    }

    fn parse_empty_parens(&mut self) -> Result<Span, SqlError> {
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok(close.span)
    }

    /// `'user'[@'host']`
    pub(super) fn parse_user_spec(&mut self) -> Result<UserSpec<'a>, SqlError> {
        let start = self.current.span;
        let mut end = start.end;
        let is_function = matches!(self.peek()?.kind, TokenKind::LParen);
        if self.is_kw("CURRENT_USER") || (self.is_kw("USER") && is_function) {
            self.advance()?;
            if is_function {
                end = self.parse_empty_parens()?.end;
            }
            return Ok(UserSpec {
                username: Cow::Borrowed(""),
                host: None,
                current: true,
                span: Span::new(start.start, end, start.line, start.column),
            });
        }
        let (username, name_span) = self.parse_user_part("username")?;
        if username.is_empty() {
            return Err(SqlError::syntax(
                "Username must not be empty",
                Some(name_span),
            ));
        }
        end = name_span.end;
        let mut host = None;
        if matches!(self.current.kind, TokenKind::At) {
            // Nothing after the `@` has been read yet.
            let unquoted = match self.peeked {
                None => self.lexer.next_host_name(),
                Some(_) => None,
            };
            let quoted = unquoted.is_none();
            self.peeked = unquoted;
            self.advance()?;
            if quoted && matches!(self.current.kind, TokenKind::Word(_)) {
                return Err(self.unexpected_token("host"));
            }
            let (name, span) = self.parse_user_part("host")?;
            if name.is_empty() {
                return Err(SqlError::syntax("Host must not be empty", Some(span)));
            }
            end = span.end;
            // The case of a host name does not matter.
            host = Some(match name.bytes().any(|b| b.is_ascii_uppercase()) {
                true => Cow::Owned(name.to_ascii_lowercase()),
                false => name,
            });
        }
        Ok(UserSpec {
            username,
            host,
            current: false,
            span: Span::new(start.start, end, start.line, start.column),
        })
    }

    fn consume_comma(&mut self) -> Result<bool, SqlError> {
        let comma = matches!(self.current.kind, TokenKind::Comma);
        if comma {
            self.advance()?;
        }
        Ok(comma)
    }

    fn parse_user_list(&mut self) -> Result<Vec<UserSpec<'a>>, SqlError> {
        let mut users = vec![self.parse_user_spec()?];
        while self.consume_comma()? {
            users.push(self.parse_user_spec()?);
        }
        Ok(users)
    }

    fn parse_str_lit(&mut self, expected: &str) -> Result<(Cow<'a, str>, Span), SqlError> {
        let tok = self.expect_kind(expected, |k| matches!(k, TokenKind::StrLit(_)))?;
        let TokenKind::StrLit(text) = tok.kind else {
            unreachable!();
        };
        Ok((text, tok.span))
    }

    /// An account with its new password, if one is given.
    fn parse_user_auth(&mut self) -> Result<UserAuth<'a>, SqlError> {
        let mut auth = UserAuth {
            user: self.parse_user_spec()?,
            password: None,
            current_password: None,
        };
        if !self.consume_kw("IDENTIFIED")? {
            return Ok(auth);
        }
        if self.consume_kw("WITH")? {
            let (plugin, span) = self.parse_word_or_str("authentication plugin name")?;
            if !plugin.eq_ignore_ascii_case(PLUGIN) {
                return Err(SqlError::plugin_not_loaded(&plugin, Some(span)));
            }
            if self.is_kw("AS") {
                return Err(SqlError::unsupported(
                    "IDENTIFIED WITH ... AS 'hash' is not supported; give the password with BY",
                    Some(self.current.span),
                ));
            }
            if !self.is_kw("BY") {
                return Ok(auth);
            }
        }
        self.expect_kw("BY")?;
        if self.is_kw("RANDOM") {
            return Err(SqlError::unsupported(
                "IDENTIFIED BY RANDOM PASSWORD is not supported",
                Some(self.current.span),
            ));
        }
        auth.password = Some(self.parse_str_lit("password string literal")?);
        self.parse_replaced_password(&mut auth)?;
        Ok(auth)
    }

    /// `[REPLACE 'current password'] [RETAIN CURRENT PASSWORD]`
    fn parse_replaced_password(&mut self, auth: &mut UserAuth<'a>) -> Result<(), SqlError> {
        if self.consume_kw("REPLACE")? {
            auth.current_password = Some(self.parse_str_lit("password string literal")?.0);
        }
        if self.is_kw("RETAIN") {
            return Err(SqlError::unsupported(
                "An account has one password; RETAIN CURRENT PASSWORD is not supported",
                Some(self.current.span),
            ));
        }
        Ok(())
    }

    fn parse_user_auths(&mut self) -> Result<Vec<UserAuth<'a>>, SqlError> {
        let mut users = vec![self.parse_user_auth()?];
        while self.consume_comma()? {
            users.push(self.parse_user_auth()?);
        }
        Ok(users)
    }

    fn parse_require_dn_clauses(
        &mut self,
        allow_initial_and: bool,
    ) -> Result<(Option<String>, Option<String>), SqlError> {
        let (mut issuer, mut subject) = (None, None);
        let mut need_clause = false;
        let mut first = true;
        loop {
            if self.consume_kw("AND")? {
                if need_clause || (first && !allow_initial_and) {
                    return Err(self.unexpected_token("ISSUER or SUBJECT"));
                }
                need_clause = true;
            }
            first = false;
            let (slot, name) = if self.is_kw("ISSUER") {
                (&mut issuer, "ISSUER")
            } else if self.is_kw("SUBJECT") {
                (&mut subject, "SUBJECT")
            } else if need_clause {
                return Err(self.unexpected_token("ISSUER or SUBJECT"));
            } else {
                return Ok((issuer, subject));
            };
            self.advance()?;
            if slot.is_some() {
                return Err(SqlError::syntax(
                    format!("Duplicate {name} clause in REQUIRE specification"),
                    Some(self.current.span),
                ));
            }
            let (dn, span) = self.parse_str_lit("DN string literal")?;
            crate::auth::validate_dn_string(&dn, &format!("REQUIRE {name}"))
                .map_err(|msg| SqlError::syntax(msg, Some(span)))?;
            *slot = Some(dn.into_owned());
            need_clause = false;
        }
    }

    fn parse_optional_require_tls(&mut self) -> Result<Option<RequireTls>, SqlError> {
        if !self.consume_kw("REQUIRE")? {
            return Ok(None);
        }
        Ok(Some(if self.consume_kw("NONE")? {
            RequireTls::None
        } else if self.consume_kw("SSL")? {
            RequireTls::Ssl
        } else if self.consume_kw("X509")? {
            let (issuer, subject) = self.parse_require_dn_clauses(true)?;
            RequireTls::X509 { issuer, subject }
        } else if self.is_kw("ISSUER") || self.is_kw("SUBJECT") {
            let (issuer, subject) = self.parse_require_dn_clauses(false)?;
            RequireTls::X509 { issuer, subject }
        } else {
            return Err(self.unexpected_token("NONE, SSL, X509, ISSUER, or SUBJECT"));
        }))
    }

    /// `[REQUIRE ...] [PASSWORD EXPIRE ... | ACCOUNT LOCK | ...]...`
    fn parse_account_options(&mut self) -> Result<AccountOptions, SqlError> {
        let mut options = AccountOptions {
            require_tls: self.parse_optional_require_tls()?,
            ..AccountOptions::default()
        };
        loop {
            let span = self.current.span;
            if self.consume_kw("ACCOUNT")? {
                options.locked = Some(if self.consume_kw("LOCK")? {
                    true
                } else {
                    self.expect_kw("UNLOCK")?;
                    false
                });
            } else if self.consume_kw("PASSWORD")? {
                if self.consume_kw("EXPIRE")? {
                    options.expiry = Some(self.parse_expiry()?);
                    continue;
                }
                // The defaults, which `SHOW CREATE USER` prints: nothing is remembered or asked.
                let known = if self.consume_kw("REUSE")? {
                    self.expect_kw("INTERVAL")?;
                    true
                } else if self.consume_kw("REQUIRE")? {
                    self.expect_kw("CURRENT")?;
                    true
                } else {
                    self.consume_kw("HISTORY")?
                };
                if !known {
                    return Err(self.unexpected_token("EXPIRE, HISTORY, REUSE, or REQUIRE"));
                }
                if !self.consume_kw("DEFAULT")? {
                    return Err(SqlError::unsupported(
                        "Only the default of this password option is supported",
                        Some(span),
                    ));
                }
            } else if [
                "WITH",
                "FAILED_LOGIN_ATTEMPTS",
                "PASSWORD_LOCK_TIME",
                "COMMENT",
                "ATTRIBUTE",
            ]
            .iter()
            .any(|kw| self.is_kw(kw))
            {
                return Err(SqlError::unsupported(
                    "Resource limits, login attempt limits and comments of accounts are not supported",
                    Some(span),
                ));
            } else {
                return Ok(options);
            }
        }
    }

    fn parse_expiry(&mut self) -> Result<PasswordExpiry, SqlError> {
        if self.consume_kw("DEFAULT")? {
            return Ok(PasswordExpiry::Default);
        }
        if self.consume_kw("NEVER")? {
            return Ok(PasswordExpiry::Never);
        }
        if !self.consume_kw("INTERVAL")? {
            return Ok(PasswordExpiry::Now);
        }
        let tok = self.expect_kind("number of days", |k| matches!(k, TokenKind::IntLit(_)))?;
        let TokenKind::IntLit(days) = tok.kind else {
            unreachable!();
        };
        self.expect_kw("DAY")?;
        u16::try_from(days)
            .ok()
            .filter(|days| *days > 0)
            .map(PasswordExpiry::Days)
            .ok_or_else(|| SqlError::wrong_value("DAY", &days.to_string(), Some(tok.span)))
    }

    fn parse_if_exists(&mut self) -> Result<bool, SqlError> {
        let given = self.consume_kw("IF")?;
        if given {
            self.expect_kw("EXISTS")?;
        }
        Ok(given)
    }

    pub(super) fn parse_create_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        let if_not_exists = self.consume_kw("IF")?;
        if if_not_exists {
            self.expect_kw("NOT")?;
            self.expect_kw("EXISTS")?;
        }
        Ok(statement(AccountStmt::CreateUser {
            if_not_exists,
            users: self.parse_user_auths()?,
            options: self.parse_account_options()?,
        }))
    }

    pub(super) fn parse_alter_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        let if_exists = self.parse_if_exists()?;
        let users = self.parse_user_auths()?;
        let options = self.parse_account_options()?;
        if options.is_empty() && users.iter().any(|user| user.password.is_none()) {
            return Err(self.unexpected_token("IDENTIFIED, REQUIRE, PASSWORD, or ACCOUNT"));
        }
        Ok(statement(AccountStmt::AlterUser {
            if_exists,
            users,
            options,
        }))
    }

    pub(super) fn parse_drop_user_body(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USER")?;
        Ok(statement(AccountStmt::DropUser {
            if_exists: self.parse_if_exists()?,
            users: self.parse_user_list()?,
        }))
    }

    pub(super) fn next_is_user(&mut self) -> Result<bool, SqlError> {
        Ok(matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("USER")))
    }

    pub(super) fn parse_rename_user(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("RENAME")?;
        self.expect_kw("USER")?;
        let mut pairs = Vec::new();
        loop {
            let from = self.parse_user_spec()?;
            self.expect_kw("TO")?;
            pairs.push((from, self.parse_user_spec()?));
            if !self.consume_comma()? {
                return Ok(statement(AccountStmt::RenameUser(pairs)));
            }
        }
    }

    /// `SET PASSWORD [FOR user] = 'password'`; `None` for any other `SET`.
    pub(super) fn parse_set_password(&mut self) -> Result<Option<Statement<'a>>, SqlError> {
        if !matches!(self.peek()?.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case("PASSWORD")) {
            return Ok(None);
        }
        let start = self.expect_kw("SET")?;
        self.expect_kw("PASSWORD")?;
        let user = if self.consume_kw("FOR")? {
            self.parse_user_spec()?
        } else {
            UserSpec {
                username: Cow::Borrowed(""),
                host: None,
                current: true,
                span: start,
            }
        };
        if self.is_kw("TO") {
            return Err(SqlError::unsupported(
                "SET PASSWORD TO RANDOM is not supported",
                Some(self.current.span),
            ));
        }
        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq | TokenKind::ColonEq))?;
        let mut auth = UserAuth {
            user,
            password: Some(self.parse_str_lit("password string literal")?),
            current_password: None,
        };
        self.parse_replaced_password(&mut auth)?;
        Ok(Some(statement(AccountStmt::SetPassword(auth))))
    }

    pub(super) fn parse_show_grants(&mut self) -> Result<Statement<'a>, SqlError> {
        let for_user = if self.consume_kw("FOR")? {
            Some(self.parse_user_spec()?)
        } else {
            None
        };
        Ok(statement(AccountStmt::ShowGrants { for_user }))
    }

    /// The rest of `SHOW CREATE USER`.
    pub(super) fn parse_show_create_user(&mut self) -> Result<Statement<'a>, SqlError> {
        Ok(statement(AccountStmt::ShowCreateUser(
            self.parse_user_spec()?,
        )))
    }

    fn parse_privilege_kind(&mut self) -> Result<PrivilegeKind, SqlError> {
        const ONE_WORD: &[(&str, PrivilegeKind)] = &[
            ("SELECT", PrivilegeKind::Select),
            ("INSERT", PrivilegeKind::Insert),
            ("UPDATE", PrivilegeKind::Update),
            ("DELETE", PrivilegeKind::Delete),
            ("ALTER", PrivilegeKind::Alter),
            ("DROP", PrivilegeKind::Drop),
            ("INDEX", PrivilegeKind::Index),
            ("REFERENCES", PrivilegeKind::References),
            ("USAGE", PrivilegeKind::Usage),
            ("SUPER", PrivilegeKind::Super),
            ("SHUTDOWN", PrivilegeKind::Shutdown),
            ("PROCESS", PrivilegeKind::Process),
            ("TRIGGER", PrivilegeKind::Trigger),
            ("SYSTEM_USER", PrivilegeKind::SystemUser),
            ("CONNECTION_ADMIN", PrivilegeKind::ConnectionAdmin),
            (
                "SYSTEM_VARIABLES_ADMIN",
                PrivilegeKind::SystemVariablesAdmin,
            ),
        ];
        for &(word, kind) in ONE_WORD {
            if self.consume_kw(word)? {
                return Ok(kind);
            }
        }
        if self.consume_kw("ALL")? {
            self.consume_kw("PRIVILEGES")?;
            return Ok(PrivilegeKind::All);
        }
        if self.consume_kw("CREATE")? {
            return Ok(if self.consume_kw("USER")? {
                PrivilegeKind::CreateUser
            } else if self.consume_kw("VIEW")? {
                PrivilegeKind::CreateView
            } else if self.consume_kw("TEMPORARY")? {
                self.expect_kw("TABLES")?;
                PrivilegeKind::CreateTemporaryTables
            } else {
                PrivilegeKind::Create
            });
        }
        if self.consume_kw("SHOW")? {
            self.expect_kw("VIEW")?;
            return Ok(PrivilegeKind::ShowView);
        }
        if self.consume_kw("LOCK")? {
            self.expect_kw("TABLES")?;
            return Ok(PrivilegeKind::LockTables);
        }
        if self.consume_kw("GRANT")? {
            self.expect_kw("OPTION")?;
            return Ok(PrivilegeKind::GrantOption);
        }
        if self.consume_kw("REPLICATION")? {
            if self.consume_kw("SLAVE")? {
                return Ok(PrivilegeKind::ReplicationSlave);
            }
            if self.consume_kw("CLIENT")? {
                return Ok(PrivilegeKind::ReplicationClient);
            }
            return Err(self.unexpected_token("SLAVE or CLIENT"));
        }
        Err(self.unexpected_token(
            "privilege name (ALL, SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES, \
             CREATE VIEW, SHOW VIEW, LOCK TABLES, CREATE TEMPORARY TABLES, TRIGGER, USAGE, CREATE USER, \
             PROCESS, SHUTDOWN, SUPER, REPLICATION SLAVE, REPLICATION CLIENT, SYSTEM_USER, \
             CONNECTION_ADMIN, SYSTEM_VARIABLES_ADMIN)",
        ))
    }

    fn parse_privilege_list(&mut self) -> Result<Vec<PrivilegeItem<'a>>, SqlError> {
        let mut privileges = Vec::new();
        loop {
            let kind = self.parse_privilege_kind()?;
            let mut columns = Vec::new();
            if matches!(self.current.kind, TokenKind::LParen)
                && matches!(
                    kind,
                    PrivilegeKind::Select
                        | PrivilegeKind::Insert
                        | PrivilegeKind::Update
                        | PrivilegeKind::References
                )
            {
                self.advance()?;
                columns.push(self.parse_ident()?);
                while self.consume_comma()? {
                    columns.push(self.parse_ident()?);
                }
                self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            }
            privileges.push(PrivilegeItem { kind, columns });
            if !self.consume_comma()? {
                return Ok(privileges);
            }
        }
    }

    fn parse_grant_target(&mut self) -> Result<GrantTarget<'a>, SqlError> {
        let start = self.current.span;
        let target = |database, table, end: Span| GrantTarget {
            database,
            table,
            span: Span::new(start.start, end.end, start.line, start.column),
        };
        if matches!(self.current.kind, TokenKind::Star) {
            self.advance()?;
            self.expect_kind("'.'", |k| matches!(k, TokenKind::Dot))?;
            let star = self.expect_kind("'*'", |k| matches!(k, TokenKind::Star))?;
            return Ok(target(None, None, star.span));
        }
        let first = self.parse_ident()?;
        if !matches!(self.current.kind, TokenKind::Dot) {
            return Ok(target(None, Some(first.name), first.span));
        }
        self.advance()?;
        // The name of a database is a pattern in MySQL, so tools escape `_` and `%`.
        let database = |name: Cow<'a, str>| match name.contains('\\') {
            true => Cow::Owned(name.replace("\\_", "_").replace("\\%", "%")),
            false => name,
        };
        if matches!(self.current.kind, TokenKind::Star) {
            let star = self.advance()?;
            return Ok(target(Some(database(first.name)), None, star.span));
        }
        let table = self.parse_ident()?;
        Ok(target(Some(first.name), Some(table.name), table.span))
    }

    pub(super) fn parse_grant(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("GRANT")?;
        let privileges = self.parse_privilege_list()?;
        self.expect_kw("ON")?;
        self.consume_kw("TABLE")?;
        let target = self.parse_grant_target()?;
        self.expect_kw("TO")?;
        let users = self.parse_user_list()?;
        let with_grant_option = self.consume_kw("WITH")?;
        if with_grant_option {
            self.expect_kw("GRANT")?;
            self.expect_kw("OPTION")?;
        }
        Ok(statement(AccountStmt::Grant {
            privileges,
            target,
            users,
            with_grant_option,
        }))
    }

    fn parse_ignore_unknown_user(&mut self) -> Result<bool, SqlError> {
        let given = self.consume_kw("IGNORE")?;
        if given {
            self.expect_kw("UNKNOWN")?;
            self.expect_kw("USER")?;
        }
        Ok(given)
    }

    pub(super) fn parse_revoke(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("REVOKE")?;
        let if_exists = self.parse_if_exists()?;
        let privileges = self.parse_privilege_list()?;
        if self.is_kw("FROM")
            && matches!(privileges.as_slice(), [all, option]
                if all.kind == PrivilegeKind::All && option.kind == PrivilegeKind::GrantOption)
        {
            self.advance()?;
            return Ok(statement(AccountStmt::RevokeAll {
                if_exists,
                users: self.parse_user_list()?,
                ignore_unknown: self.parse_ignore_unknown_user()?,
            }));
        }
        self.expect_kw("ON")?;
        self.consume_kw("TABLE")?;
        let target = self.parse_grant_target()?;
        self.expect_kw("FROM")?;
        Ok(statement(AccountStmt::Revoke {
            if_exists,
            privileges,
            target,
            users: self.parse_user_list()?,
            ignore_unknown: self.parse_ignore_unknown_user()?,
        }))
    }
}
