// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError};
use crate::memory::{FixedSecret8, FixedSecret32};
#[path = "challenge/protect_material.rs"]
mod material;
use crate::read_issuance_evidence::require_evidence;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
pub use material::ServerNonce;
use rmrtd_crypto::random::{OsSecureRandom, SecureRandom};
use rmrtd_proto::{ActiveAuthenticationProof, IssuanceRequest, PassportEvidence};
use time::{SignedDuration, UtcDateTime};
use zeroize::Zeroize;
use zeroize::Zeroizing;

const AA_NONCE_LENGTH_BYTES: usize = 8;
const CA_NONCE_LENGTH_BYTES: usize = 32;
const CHALLENGE_ID_LENGTH_BYTES: usize = 16;
const DEFAULT_CHALLENGE_TTL_SECONDS: i64 = 120;
const MAX_AA_SIGNATURE_BYTES: usize = 1024;

pub(crate) fn validate_aa_evidence_lengths(
    proof: &ActiveAuthenticationProof,
    evidence: &PassportEvidence,
) -> Result<(), ErrorReason> {
    if proof.challenge_nonce.len() != AA_NONCE_LENGTH_BYTES
        || proof.challenge_signature.len() > MAX_AA_SIGNATURE_BYTES
        || evidence
            .auth_data
            .as_ref()
            .is_some_and(|value| value.len() != AA_NONCE_LENGTH_BYTES)
        || evidence
            .aa_signature
            .as_ref()
            .is_some_and(|value| value.len() > MAX_AA_SIGNATURE_BYTES)
    {
        return Err(ErrorReason::InvalidLength);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    ActiveAuthentication,
    ChipAuthentication,
}

impl ChallengeKind {
    pub fn strongest_nonce_length(self) -> usize {
        match self {
            // ISO/IEC 7816 INTERNAL AUTHENTICATE AA flow commonly uses 8-byte challenge.
            Self::ActiveAuthentication => AA_NONCE_LENGTH_BYTES,
            // Use larger nonce for CA-bound freshness proof where protocol allows.
            Self::ChipAuthentication => CA_NONCE_LENGTH_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengePolicy {
    pub ttl: SignedDuration,
}

impl Default for ChallengePolicy {
    fn default() -> Self {
        Self {
            ttl: SignedDuration::seconds(DEFAULT_CHALLENGE_TTL_SECONDS),
        }
    }
}

/// Server-owned challenge with read-only evidence and no clone/serialization.
///
/// ```compile_fail
/// use rmrtd_core::challenge::ServerChallenge;
/// fn duplicate(challenge:ServerChallenge) { let _=challenge.clone(); }
/// ```
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ServerChallenge {
    pub(crate) challenge_id: String,
    pub(crate) session_id: String,
    #[zeroize(skip)]
    pub(crate) kind: ChallengeKind,
    pub(crate) nonce: ServerNonce,
    #[zeroize(skip)]
    pub(crate) issued_at: UtcDateTime,
    #[zeroize(skip)]
    pub(crate) expires_at: UtcDateTime,
    #[zeroize(skip)]
    pub(crate) consumed_at: Option<UtcDateTime>,
}

impl ServerChallenge {
    pub fn nonce(&self) -> &ServerNonce {
        &self.nonce
    }
    pub fn kind(&self) -> ChallengeKind {
        self.kind
    }
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn issued_at(&self) -> UtcDateTime {
        self.issued_at
    }
    pub fn expires_at(&self) -> UtcDateTime {
        self.expires_at
    }
    pub fn consumed_at(&self) -> Option<UtcDateTime> {
        self.consumed_at
    }
}

pub fn issue_server_challenge(
    session_id: &str,
    kind: ChallengeKind,
    policy: ChallengePolicy,
    now: UtcDateTime,
) -> Result<ServerChallenge, PassportValidationError> {
    issue_server_challenge_with_rng(session_id, kind, policy, now, &mut OsSecureRandom)
}

/// Issue a verifier challenge with server-supplied time and entropy.
/// Deployments must prevent nonce reuse atomically in persistence; the portable
/// `PendingAaChallenge` API makes nonce reservation part of its issuance contract.
pub fn issue_server_challenge_with_rng(
    session_id: &str,
    kind: ChallengeKind,
    policy: ChallengePolicy,
    now: UtcDateTime,
    rng: &mut impl SecureRandom,
) -> Result<ServerChallenge, PassportValidationError> {
    // CA freshness requires server-owned ephemeral agreement and new-key
    // secure messaging; an imported symmetric key cannot establish that fact.
    if kind == ChallengeKind::ChipAuthentication {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::UnsupportedOperation,
        ));
    }
    if session_id.trim().is_empty() {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }
    if policy.ttl <= SignedDuration::ZERO {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }

    let expires_at =
        now.checked_add(policy.ttl)
            .ok_or(PassportValidationError::ChallengeGeneration(
                ErrorReason::ArithmeticOverflow,
            ))?;
    let nonce = issue_nonce(kind, rng)?;
    let challenge_id_bytes = secure_random_array::<CHALLENGE_ID_LENGTH_BYTES>(rng)?;

    Ok(ServerChallenge {
        challenge_id: URL_SAFE_NO_PAD.encode(challenge_id_bytes.as_slice()),
        session_id: session_id.to_string(),
        kind,
        nonce,
        issued_at: now,
        expires_at,
        consumed_at: None,
    })
}

pub fn verify_request_challenge_binding(
    request: &IssuanceRequest,
    challenge: &ServerChallenge,
    now: UtcDateTime,
) -> Result<(), PassportValidationError> {
    if challenge.consumed_at.is_some() {
        return Err(PassportValidationError::ChallengeReplay {
            consumed_at: challenge.consumed_at.unwrap_or(challenge.issued_at),
        });
    }
    if now < challenge.issued_at {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }
    if now >= challenge.expires_at {
        return Err(PassportValidationError::ChallengeExpired {
            expired_at: challenge.expires_at,
            now,
        });
    }
    if request.session_id.as_str() != challenge.session_id {
        return Err(PassportValidationError::ChallengeSessionMismatch {});
    }

    let request_nonce = match challenge.kind {
        ChallengeKind::ActiveAuthentication => {
            let proof = request.challenge_proof.as_option().ok_or(
                PassportValidationError::ChallengeVerification(ErrorReason::MissingData),
            )?;
            validate_aa_evidence_lengths(proof, require_evidence(request)?)
                .map_err(PassportValidationError::ChallengeVerification)?;
            if proof.challenge_signature.is_empty() {
                return Err(PassportValidationError::ChallengeVerification(
                    ErrorReason::MissingData,
                ));
            }
            if proof.signature_alg.is_empty() {
                return Err(PassportValidationError::ChallengeVerification(
                    ErrorReason::MissingData,
                ));
            }
            proof.challenge_nonce.as_slice()
        }
        ChallengeKind::ChipAuthentication => {
            return Err(PassportValidationError::ChallengeVerification(
                ErrorReason::UnsupportedOperation,
            ));
        }
    };

    if !rmrtd_crypto::ct_eq(request_nonce, challenge.nonce.as_slice()) {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::IntegrityVerificationFailed,
        ));
    }
    if request_nonce.len() != challenge.kind.strongest_nonce_length() {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }
    Ok(())
}

pub fn mark_challenge_consumed(
    challenge: &mut ServerChallenge,
    now: UtcDateTime,
) -> Result<(), PassportValidationError> {
    if challenge.consumed_at.is_some() {
        return Err(PassportValidationError::ChallengeReplay {
            consumed_at: challenge.consumed_at.unwrap_or(challenge.issued_at),
        });
    }
    if now < challenge.issued_at {
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }
    if now >= challenge.expires_at {
        return Err(PassportValidationError::ChallengeExpired {
            expired_at: challenge.expires_at,
            now,
        });
    }

    challenge.consumed_at = Some(now);
    Ok(())
}

pub fn invalidate_challenge(challenge: &mut ServerChallenge, now: UtcDateTime) {
    if challenge.consumed_at.is_none() {
        challenge.consumed_at = Some(now);
    }
    challenge.expires_at = now;
    challenge.nonce.as_mut_slice().zeroize();
}

fn issue_nonce(
    kind: ChallengeKind,
    rng: &mut impl SecureRandom,
) -> Result<ServerNonce, PassportValidationError> {
    match kind {
        ChallengeKind::ActiveAuthentication => {
            let bytes = secure_random_array::<AA_NONCE_LENGTH_BYTES>(rng)?;
            FixedSecret8::from_slice(
                bytes.as_slice(),
                crate::errors::ValidationContext::ChallengeNonce,
            )
            .map(ServerNonce::ActiveAuthentication)
            .map_err(|_| {
                PassportValidationError::ChallengeGeneration(
                    ErrorReason::InternalInvariantViolation,
                )
            })
        }
        ChallengeKind::ChipAuthentication => {
            let bytes = secure_random_array::<CA_NONCE_LENGTH_BYTES>(rng)?;
            FixedSecret32::from_slice(
                bytes.as_slice(),
                crate::errors::ValidationContext::ChallengeNonce,
            )
            .map(ServerNonce::ChipAuthentication)
            .map_err(|_| {
                PassportValidationError::ChallengeGeneration(
                    ErrorReason::InternalInvariantViolation,
                )
            })
        }
    }
}

fn secure_random_array<const N: usize>(
    rng: &mut impl SecureRandom,
) -> Result<Zeroizing<[u8; N]>, PassportValidationError> {
    if N == 0 {
        return Err(PassportValidationError::ChallengeGeneration(
            ErrorReason::InvalidInput,
        ));
    }
    let mut out = Zeroizing::new([0_u8; N]);
    rmrtd_crypto::random::fill_random_with(
        rng,
        out.as_mut_slice(),
        rmrtd_crypto::random::RngOutputKind::Generic,
    )?;
    Ok(out)
}

impl std::fmt::Debug for ServerChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServerChallenge([REDACTED])")
    }
}
