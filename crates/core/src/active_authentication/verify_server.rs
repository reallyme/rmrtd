// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    AA_NONCE_BYTES, AaErrorReason as R, AaNonce, AaResponse, AaStoreErrorReason,
    AuthenticatedAaKey, SignatureVerifiedAa,
};
use rmrtd_crypto::active_authentication::AaCryptoProvider;
use rmrtd_crypto::primitives::SecretBytes;
use rmrtd_crypto::random::{RngOutputKind, SecureRandom, fill_random_with};
use zeroize::Zeroizing;

const MAX_CHALLENGE_LIFETIME_SECONDS: i64 = 300;
const MAX_NONCE_DRAWS: usize = 16;
/// Server persistence boundary: atomically reserve a nonce never previously used
/// by this verifier, including BAC/PACE. A false result denotes a collision.
/// Retention and cross-process uniqueness are responsibilities of the adapter.
pub trait AaNonceRegistry {
    fn reserve(&mut self, nonce: &[u8; AA_NONCE_BYTES]) -> Result<bool, AaStoreErrorReason>;
}
/// Opaque server session context, supplied independently of client evidence.
pub struct AaSessionBinding {
    bytes: SecretBytes,
}
impl AaSessionBinding {
    pub fn new(server_binding: &[u8; 32]) -> Result<Self, R> {
        Ok(Self {
            bytes: SecretBytes::from_slice(server_binding)?,
        })
    }
}
impl zeroize::ZeroizeOnDrop for AaSessionBinding {}

/// Issued only through server entropy and nonce reservation. Consumed on every
/// verification attempt, including failure; it cannot be cloned or imported.
///
/// ```compile_fail
/// use rmrtd_core::active_authentication::PendingAaChallenge;
/// fn duplicate(challenge: PendingAaChallenge) { let _ = challenge.clone(); }
/// ```
///
/// ```compile_fail
/// use rmrtd_core::active_authentication::{PendingAaChallenge,AuthenticatedAaKey,AaSessionBinding,AaResponse};
/// use rmrtd_crypto::active_authentication::SoftwareAaCrypto;
/// fn retry(pending:PendingAaChallenge,key:&AuthenticatedAaKey,session:&AaSessionBinding,response:&AaResponse) {
///     let _=pending.verify(key,session,response,&SoftwareAaCrypto,||0);
///     let _=pending.verify(key,session,response,&SoftwareAaCrypto,||0);
/// }
/// ```
pub struct PendingAaChallenge {
    nonce: AaNonce,
    document: SecretBytes,
    session: SecretBytes,
    issued: i64,
    expires: i64,
}
impl PendingAaChallenge {
    pub fn issue(
        key: &AuthenticatedAaKey,
        session: &AaSessionBinding,
        now: i64,
        lifetime_seconds: i64,
        rng: &mut impl SecureRandom,
        registry: &mut impl AaNonceRegistry,
    ) -> Result<Self, R> {
        if now < 0 || !(1..=MAX_CHALLENGE_LIFETIME_SECONDS).contains(&lifetime_seconds) {
            return Err(R::Time);
        }
        let expires = now.checked_add(lifetime_seconds).ok_or(R::Time)?;
        let mut nonce = Zeroizing::new([0; AA_NONCE_BYTES]);
        for _ in 0..MAX_NONCE_DRAWS {
            fill_random_with(rng, &mut nonce[..], RngOutputKind::Generic).map_err(|_| R::Random)?;
            // ICAO 9303-11 6.1.2.1 prohibits challenge reuse. RNG success
            // alone does not establish uniqueness across server instances.
            if registry.reserve(&nonce).map_err(R::Store)? {
                return Ok(Self {
                    nonce: AaNonce::from_slice(&nonce[..])?,
                    document: SecretBytes::from_slice(key.document_binding())?,
                    session: SecretBytes::from_slice(session.bytes.expose_secret())?,
                    issued: now,
                    expires,
                });
            }
        }
        Err(R::Random)
    }
    pub fn nonce(&self) -> &AaNonce {
        &self.nonce
    }
    pub fn expires_at(&self) -> i64 {
        self.expires
    }
    pub fn verify(
        self,
        key: &AuthenticatedAaKey,
        session: &AaSessionBinding,
        response: &AaResponse,
        provider: &impl AaCryptoProvider,
        mut clock: impl FnMut() -> i64,
    ) -> Result<VerifiedAa, R> {
        let before = clock();
        self.check_time(before)?;
        if !rmrtd_crypto::ct_eq(self.document.expose_secret(), key.document_binding())
            || !rmrtd_crypto::ct_eq(self.session.expose_secret(), session.bytes.expose_secret())
        {
            return Err(R::Binding);
        }
        if !rmrtd_crypto::ct_eq(self.nonce.bytes(), response.nonce().bytes()) {
            return Err(R::Challenge);
        }
        let signature = key.key().verify_response(response, provider)?;
        let after = clock();
        self.check_time(after)?;
        if after < before {
            return Err(R::Time);
        }
        Ok(VerifiedAa {
            signature,
            document: self.document,
            session: self.session,
            verified_at: after,
        })
    }
    fn check_time(&self, now: i64) -> Result<(), R> {
        if now < self.issued {
            return Err(R::Time);
        }
        if now >= self.expires {
            return Err(R::Expired);
        }
        Ok(())
    }
}
impl zeroize::ZeroizeOnDrop for PendingAaChallenge {}
/// Valid signature under an issuer-authenticated key, bound to this server's
/// fresh one-use challenge and session. It makes no visual holder claim.
pub struct VerifiedAa {
    signature: SignatureVerifiedAa,
    document: SecretBytes,
    session: SecretBytes,
    verified_at: i64,
}
impl VerifiedAa {
    pub fn signature(&self) -> &SignatureVerifiedAa {
        &self.signature
    }
    pub fn document_binding(&self) -> &[u8] {
        self.document.expose_secret()
    }
    pub fn session_binding(&self) -> &[u8] {
        self.session.expose_secret()
    }
    pub fn verified_at(&self) -> i64 {
        self.verified_at
    }
}
impl zeroize::ZeroizeOnDrop for VerifiedAa {}
