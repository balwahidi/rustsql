//! The end of the handshake: who is it, may they connect, and to which database.

use super::{
    CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS, ConnStream, ConnectionContext, PacketReadError,
    flush_wire_buf, read_login_packet, refused_packet, write_packet,
};
use crate::auth::{AuthenticatedUser, LoginRequest, LoginStep};
use crate::catalog::{is_performance_schema_name, is_reserved_database_name};
use crate::error::SqlError;

/// An account that has logged in.
pub(super) struct LoggedIn {
    pub user: AuthenticatedUser,
    pub database: Option<String>,
    /// The password has expired, and nothing else is done until there is a new one.
    pub must_change_password: bool,
}

/// A refused login: the error for the client and the reason for the log.
pub(super) struct Refused {
    pub err: SqlError,
    pub reason: &'static str,
}

pub(super) struct Login<'c> {
    pub ctx: &'c ConnectionContext,
    /// The packet number of the last packet of the client.
    pub seq: u8,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Login<'_> {
    /// Checks the password. The next packet for the client has the number `self.seq + 1`. `None`
    /// if the client is gone.
    pub(super) fn authenticate(
        &mut self,
        conn: &mut ConnStream,
        out_buf: &mut Vec<u8>,
        request: &LoginRequest<'_>,
    ) -> Option<Result<AuthenticatedUser, Refused>> {
        let refused = Refused {
            err: SqlError::access_denied_for_host(
                request.username,
                &self.ctx.peer_ip.to_string(),
                // After a switch of the plugin, a client without a password sends one zero byte.
                !matches!(request.response, [] | [0]),
            ),
            reason: "access denied",
        };
        let accounts = &self.ctx.accounts;
        match accounts.check_login(request) {
            LoginStep::Denied => Some(Err(refused)),
            LoginStep::Accepted(user) => {
                // The mark of a successful fast authentication; the OK packet follows.
                self.seq = write_packet(out_buf, self.seq.wrapping_add(1), &[1, 3])
                    .ok()?
                    .wrapping_sub(1);
                Some(Ok(user))
            }
            LoginStep::SendPassword(pending) => {
                write_packet(out_buf, self.seq.wrapping_add(1), &[1, 4]).ok()?;
                self.bytes_out += flush_wire_buf(conn, out_buf, &self.ctx.observability).ok()?;
                let limit = self.ctx.max_packet_bytes;
                let expected = self.seq.wrapping_add(2);
                let (seq, reply) = match read_login_packet(conn, limit, expected) {
                    Ok(Some(reply)) => reply,
                    Ok(None) | Err(PacketReadError::Io(_)) => return None,
                    Err(error) => {
                        let (seq, err) = refused_packet(&error, limit);
                        self.seq = seq.wrapping_sub(1);
                        let reason = "the packet with the password cannot be read";
                        return Some(Err(Refused { err, reason }));
                    }
                };
                let received = (reply.len() + 4) as u64;
                self.ctx.observability.record_bytes_in(received);
                self.bytes_in += received;
                self.seq = seq;
                let password = reply.strip_suffix(&[0]).unwrap_or(&reply);
                let user = std::str::from_utf8(password)
                    .ok()
                    .and_then(|password| accounts.check_password(&pending, request, password));
                Some(user.ok_or(refused))
            }
        }
    }

    /// Whether an account that has shown its password may connect, and to which database.
    pub(super) fn admit(
        &self,
        user: AuthenticatedUser,
        client_capabilities: u32,
        database: Option<&str>,
    ) -> Result<LoggedIn, Refused> {
        let ctx = self.ctx;
        let handles_expired = client_capabilities & CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS != 0;
        let must_change_password = (ctx.accounts)
            .check_account_state(&user, &ctx.peer_ip.to_string(), handles_expired)
            .map_err(|err| Refused {
                reason: match err.errno {
                    3118 => "the account is locked",
                    _ => "the password has expired",
                },
                err,
            })?;
        // One connection more than `max_connections` is let in, for an administrator.
        if ctx.over_limit()
            && !ctx
                .accounts
                .has_connection_admin(&user.username, &user.host)
        {
            return Err(Refused {
                err: SqlError::too_many_connections(),
                reason: "too many connections",
            });
        }
        let database = match database {
            Some(db) => Some(self.initial_database(&user, db)?),
            None => None,
        };
        Ok(LoggedIn {
            user,
            database,
            must_change_password,
        })
    }

    fn initial_database(&self, user: &AuthenticatedUser, db: &str) -> Result<String, Refused> {
        let accounts = &self.ctx.accounts;
        let allowed = if is_performance_schema_name(db) {
            accounts.has_super_or_admin(&user.username, &user.host)
        } else {
            is_reserved_database_name(db)
                || accounts.has_any_database_privilege(&user.username, &user.host, db)
        };
        if !allowed {
            return Err(Refused {
                err: SqlError::db_access_denied(&user.username, &user.host, db, None),
                reason: "no access to the requested database",
            });
        }
        if is_performance_schema_name(db) {
            return Ok("performance_schema".to_owned());
        }
        if is_reserved_database_name(db) {
            return Ok("information_schema".to_owned());
        }
        (self.ctx.catalog.resolve_database(db)).ok_or_else(|| Refused {
            err: SqlError::unknown_database(db, None),
            reason: "unknown database",
        })
    }
}
