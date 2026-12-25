//! How the password of an account is stored and checked.
//!
//! `caching_sha2_password` lets a client prove without TLS that it knows the password, but the
//! server needs `SHA256(SHA256(password))` for that, so nothing else can be stored for an account
//! that may log in without TLS. MySQL avoids it with a second, "full" authentication in which the
//! client sends the password itself, over TLS or encrypted with an RSA key of the server. This
//! server has no RSA key; accounts that `REQUIRE` TLS are always able to send the password, so
//! their hash is salted and slow to guess, and it is checked by full authentication. The fast hash
//! of an account that has logged in this way is remembered until the server stops, as in MySQL.
//! Over TLS everybody else who does not get in at once is asked for the password too, so that a
//! stranger cannot tell names that exist from others.

use std::num::NonZeroU32;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const ITERATIONS: NonZeroU32 = NonZeroU32::new(100_000).unwrap();
const SALT_BYTES: usize = 20;

/// What is stored of a password.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Credential {
    /// `SHA256(SHA256(password))`
    Fast([u8; 32]),
    /// The same, stretched with a salt.
    Salted {
        salt: [u8; SALT_BYTES],
        iterations: u32,
        digest: [u8; 32],
    },
}

fn stretch(fast: &[u8; 32], salt: &[u8], iterations: NonZeroU32) -> [u8; 32] {
    let mut digest = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        fast,
        &mut digest,
    );
    digest
}

impl Credential {
    /// The hash to store for a password with the given fast hash.
    pub(super) fn new(fast: [u8; 32], salted: bool) -> Result<Self, String> {
        if !salted {
            return Ok(Self::Fast(fast));
        }
        let mut salt = [0; SALT_BYTES];
        getrandom::getrandom(&mut salt).map_err(|err| format!("no random salt: {err}"))?;
        Ok(Self::Salted {
            digest: stretch(&fast, &salt, ITERATIONS),
            salt,
            iterations: ITERATIONS.get(),
        })
    }

    /// The 32 bytes that tell this password from any other one of the account.
    pub(super) const fn stored(&self) -> &[u8; 32] {
        match self {
            Self::Fast(fast) => fast,
            Self::Salted { digest, .. } => digest,
        }
    }

    pub(super) const fn fast(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Fast(fast) => Some(fast),
            Self::Salted { .. } => None,
        }
    }

    /// Whether `fast` is the hash of the password. Slow for a salted hash.
    pub(super) fn matches(&self, fast: &[u8; 32]) -> bool {
        match self {
            Self::Fast(stored) => bool::from(stored.ct_eq(fast)),
            Self::Salted {
                salt,
                iterations,
                digest,
            } => NonZeroU32::new(*iterations)
                .is_some_and(|n| bool::from(stretch(fast, salt, n).ct_eq(digest))),
        }
    }

    /// [`Self::matches`] that is slow for every account and for none (`None`): the time must not
    /// tell a stranger which names exist, nor how their passwords are stored.
    pub(super) fn matches_slowly(credential: Option<&Self>, fast: &[u8; 32]) -> bool {
        if !matches!(credential, Some(Self::Salted { .. })) {
            std::hint::black_box(stretch(fast, &[0; SALT_BYTES], ITERATIONS));
        }
        credential.is_some_and(|credential| credential.matches(fast))
    }
}

/// Computes MySQL `caching_sha2_password` stage2 hash `SHA256(SHA256(password))`.
/// Plaintext passwords and `stage1` are NEVER persisted.
pub fn compute_password_stage2(password: &str) -> [u8; 32] {
    let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    Sha256::digest(stage1).into()
}

/// Verifies a 32-byte `caching_sha2_password` fast-auth scramble using ONLY stored `stage2`.
///
/// Client computes: `token = XOR(stage1, SHA256(stage2 || nonce))`.
/// Server recovers `candidate_stage1 = XOR(token, SHA256(stage2 || nonce))` and checks
/// `SHA256(candidate_stage1) == stage2` in constant time.
pub fn verify_stage2_scramble(stage2: &[u8; 32], nonce: &[u8; 20], response: &[u8]) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(stage2);
    hasher.update(nonce);
    let stage3: [u8; 32] = hasher.finalize().into();

    if response.len() != 32 {
        let _ = [0u8; 32].ct_eq(stage2);
        return false;
    }

    let mut candidate_stage1 = [0u8; 32];
    for i in 0..32 {
        candidate_stage1[i] = response[i] ^ stage3[i];
    }
    let candidate_stage2: [u8; 32] = Sha256::digest(candidate_stage1).into();
    bool::from(candidate_stage2.ct_eq(stage2))
}
