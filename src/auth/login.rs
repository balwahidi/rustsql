//! Checking who connects: the password, the TLS requirements, and accounts that are locked or
//! whose password has expired.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use subtle::ConstantTimeEq;

use super::{
    Account, AccountMap, AccountStore, AuthenticatedUser, ClientCertInfo, Credential,
    PasswordLifetime, Privilege, ReplicationAuthError, compute_password_stage2, unix_now,
    verify_stage2_scramble,
};
use crate::error::{ErrorCategory, SqlError};

const SECONDS_PER_DAY: u64 = 86_400;
/// What a client sends to show that it knows the password, if it has one.
const SCRAMBLE_BYTES: usize = 32;

/// What a client sent, and how it is connected.
pub(crate) struct LoginRequest<'a> {
    pub username: &'a str,
    pub peer_ip: IpAddr,
    pub nonce: &'a [u8; 20],
    pub response: &'a [u8],
    pub tls_active: bool,
    pub client_cert: Option<&'a ClientCertInfo>,
}

/// A login that goes on with the password itself, because the first answer did not prove it.
pub(crate) struct PendingLogin {
    /// `None` if no account has the name. The client is not told before it has sent a password.
    key: Option<(String, String)>,
}

pub(crate) enum LoginStep {
    Accepted(AuthenticatedUser),
    /// Full authentication: ask for the password over TLS, then see
    /// [`AccountStore::check_password`].
    SendPassword(PendingLogin),
    Denied,
}

/// The session of a connection that has logged in; see [`AccountStore::for_logged_in`].
#[derive(Debug, Clone)]
pub(super) struct Login {
    pub(super) user: AuthenticatedUser,
    /// The address that error messages name.
    pub(super) client_host: Box<str>,
    /// The password has expired: nothing but a new one is accepted.
    pub(super) must_change_password: Arc<AtomicBool>,
}

fn identity(acct: &Account) -> AuthenticatedUser {
    AuthenticatedUser {
        username: acct.username.clone(),
        host: acct.host.clone(),
    }
}

fn is_expired(acct: &Account) -> bool {
    acct.state.expired
        || match acct.state.lifetime {
            PasswordLifetime::Days(days) => {
                unix_now()
                    >= (acct.state.password_changed)
                        .saturating_add(u64::from(days) * SECONDS_PER_DAY)
            }
            PasswordLifetime::Default | PasswordLifetime::Never => false,
        }
}

impl AccountStore {
    /// The same accounts for the session of a connection that has logged in. Its host is the one of
    /// its account, so if that account is dropped, the session is left without privileges and does
    /// not act as another account of the same name.
    #[must_use]
    pub(crate) fn for_logged_in(
        mut self,
        user: &AuthenticatedUser,
        client_host: &str,
        must_change_password: bool,
    ) -> Self {
        self.login = Some(Login {
            user: user.clone(),
            client_host: client_host.into(),
            must_change_password: Arc::new(AtomicBool::new(must_change_password)),
        });
        self
    }

    /// Whether this session must set a new password before it does anything else.
    pub(crate) fn must_change_password(&self) -> bool {
        (self.login.as_ref()).is_some_and(|l| l.must_change_password.load(Ordering::Relaxed))
    }

    pub(crate) fn password_was_changed(&self) {
        if let Some(login) = &self.login {
            login.must_change_password.store(false, Ordering::Relaxed);
        }
    }

    /// The account that a login gets, if the client knows its password. The most specific host
    /// wins, without a second try for less specific ones.
    pub(crate) fn check_login(&self, request: &LoginRequest<'_>) -> LoginStep {
        let inner = self.lock();
        let key = Self::find_best_matching_key(&inner.accounts, request.username, request.peer_ip);
        let acct = key.as_ref().and_then(|key| inner.accounts.get(key));
        let fast = acct.and_then(|acct| inner.fast_hash(acct));
        // Checked against zeros if there is nothing to check, so that it takes the same time.
        let is_proof =
            verify_stage2_scramble(&fast.unwrap_or_default(), request.nonce, request.response)
                && fast.is_some();
        match acct {
            Some(acct) if is_proof => {
                match (acct.require_tls).satisfied_by(request.tls_active, request.client_cert) {
                    true => LoginStep::Accepted(identity(acct)),
                    false => LoginStep::Denied,
                }
            }
            // As in MySQL, not only for those of whom a salted hash is stored: the others would
            // learn here that the name does not exist or that the password is wrong.
            _ if request.tls_active && request.response.len() == SCRAMBLE_BYTES => {
                LoginStep::SendPassword(PendingLogin { key })
            }
            _ => LoginStep::Denied,
        }
    }

    /// Whether a login was denied because the connection does not meet the `REQUIRE` clause of the
    /// account, although the password is right.
    pub(crate) fn lacks_tls(&self, request: &LoginRequest<'_>) -> bool {
        let inner = self.lock();
        let Some(acct) =
            Self::find_best_matching_key(&inner.accounts, request.username, request.peer_ip)
                .and_then(|key| inner.accounts.get(&key))
        else {
            return false;
        };
        !(acct.require_tls).satisfied_by(request.tls_active, request.client_cert)
            && (inner.fast_hash(acct))
                .is_some_and(|fast| verify_stage2_scramble(&fast, request.nonce, request.response))
    }

    /// The second step of a login: checks the password itself. Its fast hash is remembered, so the
    /// next login of the account takes one step.
    pub(crate) fn check_password(
        &self,
        login: &PendingLogin,
        request: &LoginRequest<'_>,
        password: &str,
    ) -> Option<AuthenticatedUser> {
        let credential = (login.key.as_ref())
            .and_then(|key| Some(self.lock().accounts.get(key)?.credential.clone()));
        let fast = compute_password_stage2(password);
        // Slow on purpose, so not while the accounts are locked.
        if !Credential::matches_slowly(credential.as_ref(), &fast) {
            return None;
        }
        let (key, credential) = (login.key.as_ref()?, credential?);
        let mut inner = self.lock();
        let acct = inner.accounts.get(key)?;
        if acct.credential != credential {
            return None;
        }
        let tls_ok = (acct.require_tls).satisfied_by(request.tls_active, request.client_cert);
        let user = identity(acct);
        if credential.fast().is_none() {
            (inner.fast_hashes).insert(key.clone(), (*credential.stored(), fast));
        }
        tls_ok.then_some(user)
    }

    /// Keeps the fast hash of an account until the server stops, if only a salted one is stored.
    pub(super) fn remember_fast_hash(&self, key: &(String, String), fast: &[u8; 32]) {
        let Some(credential) = self.lock().accounts.get(key).map(|a| a.credential.clone()) else {
            return;
        };
        if credential.fast().is_none() && credential.matches(fast) {
            (self.lock().fast_hashes).insert(key.clone(), (*credential.stored(), *fast));
        }
    }

    /// Refuses a locked account, and one with an expired password unless the client can set a new
    /// one in this connection. `Ok(true)` if it has to.
    pub(crate) fn check_account_state(
        &self,
        user: &AuthenticatedUser,
        client_host: &str,
        client_handles_expired: bool,
    ) -> Result<bool, SqlError> {
        let inner = self.lock();
        let key = (user.username.clone(), user.host.clone());
        let Some(acct) = inner.accounts.get(&key) else {
            return Err(SqlError::access_denied_for_host(
                &user.username,
                client_host,
                true,
            ));
        };
        if acct.state.locked {
            return Err(SqlError::new(
                ErrorCategory::Auth,
                3118,
                "HY000",
                format!(
                    "Access denied for user '{}'@'{client_host}'. Account is locked.",
                    user.username
                ),
                None,
            ));
        }
        let expired = is_expired(acct);
        if expired && !client_handles_expired {
            return Err(SqlError::new(
                ErrorCategory::Auth,
                1862,
                "HY000",
                "Your password has expired. To log in you must change it using a client that \
                 supports expired passwords.",
                None,
            ));
        }
        Ok(expired)
    }

    /// Constant-time `caching_sha2_password` fast-auth verification over loopback hosts
    /// (`127.0.0.1`, `localhost`, `%`) with no TLS.
    pub fn authenticate(
        &self,
        username: &str,
        nonce: &[u8; 20],
        response: &[u8],
    ) -> Option<AuthenticatedUser> {
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        self.authenticate_connection(username, peer, nonce, response, false, None)
    }

    /// [`Self::check_login`] for a caller that cannot ask for the password.
    pub fn authenticate_connection(
        &self,
        username: &str,
        peer_ip: IpAddr,
        nonce: &[u8; 20],
        response: &[u8],
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> Option<AuthenticatedUser> {
        match self.check_login(&LoginRequest {
            username,
            peer_ip,
            nonce,
            response,
            tls_active,
            client_cert,
        }) {
            LoginStep::Accepted(user) => Some(user),
            LoginStep::SendPassword(_) | LoginStep::Denied => None,
        }
    }

    /// Checks that an account that has shown its password may read the log as a replica. Returns
    /// the bytes that tell its password from another, for [`Self::verify_replication_unchanged`].
    pub(crate) fn authorize_replica(
        &self,
        user: &AuthenticatedUser,
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> Result<[u8; 32], ReplicationAuthError> {
        let inner = self.lock();
        let key = (user.username.clone(), user.host.clone());
        let acct = (inner.accounts.get(&key)).ok_or(ReplicationAuthError::BadCredentials)?;
        if acct.state.locked || is_expired(acct) {
            return Err(ReplicationAuthError::BadCredentials);
        }
        if !acct.require_tls.satisfied_by(tls_active, client_cert) {
            return Err(ReplicationAuthError::TlsRequired);
        }
        if !(acct.global_privs).intersects(Privilege::REPLICATION_SLAVE | Privilege::SUPER) {
            return Err(ReplicationAuthError::MissingPrivilege);
        }
        Ok(*acct.credential.stored())
    }

    /// Returns true if the exact `(username, host)` account still exists, is not locked, still
    /// holds global `REPLICATION SLAVE` or `SUPER`, still has the same password, still satisfies
    /// `RequireTls` for the active transport/certificate, and (when `peer_ip` is provided) is still
    /// the highest-precedence host ACL match for that peer.
    pub fn verify_replication_unchanged(
        &self,
        username: &str,
        host: &str,
        peer_ip: Option<IpAddr>,
        password_id: &[u8; 32],
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> bool {
        let inner = self.lock();
        let key = (username.to_owned(), host.to_owned());
        if let Some(ip) = peer_ip
            && Self::find_best_matching_key(&inner.accounts, username, ip).as_ref() != Some(&key)
        {
            return false;
        }
        inner.accounts.get(&key).is_some_and(|a| {
            !a.state.locked
                && (a.global_privs).intersects(Privilege::REPLICATION_SLAVE | Privilege::SUPER)
                && bool::from(a.credential.stored().ct_eq(password_id))
                && a.require_tls.satisfied_by(tls_active, client_cert)
        })
    }

    pub(super) fn find_best_matching_key(
        accounts: &AccountMap,
        username: &str,
        peer_ip: IpAddr,
    ) -> Option<(String, String)> {
        (accounts.values())
            .filter(|acct| acct.username == username)
            .filter_map(|acct| Some((super::host_match_precedence(&acct.host, peer_ip)?, acct)))
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(_, acct)| (acct.username.clone(), acct.host.clone()))
    }
}
