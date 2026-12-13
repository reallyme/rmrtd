// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    AuthenticatedCaKey, CaAgreement, CaError, CaErrorReason as R, CaStage, CaStoreErrorReason,
    CaTransport, CaWireMode, ConfirmedCaSession,
};
use crate::security::secure_messaging::SecureMessagingSession;
use rmrtd_crypto::{primitives::SecretBytes, random::SecureRandom};
const MAX_LIFETIME_SECONDS: i64 = 300;
const MAX_EPHEMERAL_DRAWS: usize = 16;
/// Trusted atomic storage reserves SHA-256 fingerprints of ephemeral public values
/// across all verifier instances and documents. Group identity plus fixed-width
/// EC x (covering both point signs), or the minimal DH value, defines a reservation.
/// Retain reservations even
/// when an attempt fails; private scalar reuse would repeat agreement keys/SSCs.
pub trait CaEphemeralRegistry {
    fn reserve(&mut self, fingerprint: &[u8; 32]) -> Result<bool, CaStoreErrorReason>;
}
pub struct CaSessionBinding {
    bytes: SecretBytes,
}
impl CaSessionBinding {
    pub fn new(server_context: &[u8; 32]) -> Result<Self, R> {
        Ok(Self {
            bytes: SecretBytes::from_slice(server_context)?,
        })
    }
}
impl zeroize::ZeroizeOnDrop for CaSessionBinding {}
/// Server-owned challenge. Never export or persist session keys in client state.
/// Every verification attempt consumes this owner, including all failures.
/// ```compile_fail
/// use rmrtd_core::chip_authentication::PendingCaChallenge;
/// fn duplicate(challenge:PendingCaChallenge){let _=challenge.clone();}
/// ```
/// ```compile_fail
/// use rmrtd_core::chip_authentication::{PendingCaChallenge,AuthenticatedCaKey,CaSessionBinding,CaTransport,CaWireMode};
/// use rmrtd_core::SecureMessagingSession;
/// fn reuse(challenge:PendingCaChallenge,key:&AuthenticatedCaKey,session:&CaSessionBinding,transport:&mut impl CaTransport,a:SecureMessagingSession,b:SecureMessagingSession){
///     let _=challenge.verify(key,session,transport,a,CaWireMode::Extended,||1);
///     let _=challenge.verify(key,session,transport,b,CaWireMode::Extended,||1);
/// }
/// ```
pub struct PendingCaChallenge {
    agreement: CaAgreement,
    document: SecretBytes,
    session: SecretBytes,
    fingerprint: SecretBytes,
    issued: i64,
    expires: i64,
}
impl PendingCaChallenge {
    pub fn issue(
        key: &AuthenticatedCaKey,
        session: &CaSessionBinding,
        now: i64,
        lifetime_seconds: i64,
        rng: &mut impl SecureRandom,
        registry: &mut impl CaEphemeralRegistry,
    ) -> Result<Self, R> {
        if now < 0 || !(1..=MAX_LIFETIME_SECONDS).contains(&lifetime_seconds) {
            return Err(R::Time);
        }
        let expires = now.checked_add(lifetime_seconds).ok_or(R::Time)?;
        for _ in 0..MAX_EPHEMERAL_DRAWS {
            let agreement = key.key.start(rng)?;
            let fingerprint = zeroize::Zeroizing::new(agreement.fingerprint()?);
            if registry.reserve(&fingerprint).map_err(R::Store)? {
                return Ok(Self {
                    agreement,
                    document: SecretBytes::from_slice(key.document_binding())?,
                    session: SecretBytes::from_slice(session.bytes.expose_secret())?,
                    fingerprint: SecretBytes::from_slice(&fingerprint[..])?,
                    issued: now,
                    expires,
                });
            }
        }
        Err(R::Random)
    }
    pub fn public_value(&self) -> &[u8] {
        self.agreement.public_value()
    }
    pub fn expires_at(&self) -> i64 {
        self.expires
    }
    /// Run this on the verifier holding the private state. The transport may
    /// relay APDUs through an untrusted client; that client receives no keys.
    /// Non-transferability and relay limitations are intrinsic to CA.
    pub fn verify(
        self,
        key: &AuthenticatedCaKey,
        session: &CaSessionBinding,
        transport: &mut impl CaTransport,
        previous: SecureMessagingSession,
        wire: CaWireMode,
        mut clock: impl FnMut() -> i64,
    ) -> Result<VerifiedCa, CaError> {
        let before = clock();
        check_time(self.issued, self.expires, before).map_err(|r| CaStage::Server.failure(r))?;
        if !rmrtd_crypto::ct_eq(self.document.expose_secret(), key.document_binding())
            || !rmrtd_crypto::ct_eq(self.session.expose_secret(), session.bytes.expose_secret())
            || self.agreement.suite != key.key.suite
            || *self.agreement.key_id != key.key.key_id
        {
            return Err(CaStage::Server.failure(R::Binding));
        }
        let confirmed = self
            .agreement
            .establish(transport, previous, wire)?
            .confirm(transport)?;
        let after = clock();
        check_time(self.issued, self.expires, after).map_err(|r| CaStage::Server.failure(r))?;
        if after < before {
            return Err(CaStage::Server.failure(R::Time));
        }
        Ok(VerifiedCa {
            confirmed,
            document: self.document,
            session: self.session,
            fingerprint: self.fingerprint,
            verified_at: after,
        })
    }
}
fn check_time(issued: i64, expires: i64, now: i64) -> Result<(), R> {
    if now < issued {
        Err(R::Time)
    } else if now >= expires {
        Err(R::Expired)
    } else {
        Ok(())
    }
}
impl zeroize::ZeroizeOnDrop for PendingCaChallenge {}
/// Issuer-authenticated CA with new-key confirmation under the server's fresh,
/// reserved ephemeral key and session. No client-reported success is imported.
pub struct VerifiedCa {
    confirmed: ConfirmedCaSession,
    document: SecretBytes,
    session: SecretBytes,
    fingerprint: SecretBytes,
    verified_at: i64,
}
impl VerifiedCa {
    pub(crate) fn card_channel(&mut self) -> &mut SecureMessagingSession {
        self.confirmed.card_channel()
    }
    pub(crate) fn into_ta_confirmed(self) -> ConfirmedCaSession {
        self.confirmed
    }
    pub fn suite(&self) -> super::CaSuite {
        self.confirmed.suite()
    }
    pub fn key_id(&self) -> Option<u32> {
        self.confirmed.key_id()
    }
    pub fn compressed_public_key(&self) -> &[u8] {
        self.confirmed.compressed_public_key()
    }

    pub fn document_binding(&self) -> &[u8] {
        self.document.expose_secret()
    }
    pub fn session_binding(&self) -> &[u8] {
        self.session.expose_secret()
    }
    pub fn challenge_fingerprint(&self) -> &[u8] {
        self.fingerprint.expose_secret()
    }
    pub fn verified_at(&self) -> i64 {
        self.verified_at
    }
    pub fn into_channel(self) -> SecureMessagingSession {
        self.confirmed.into_channel()
    }
}
impl zeroize::ZeroizeOnDrop for VerifiedCa {}
