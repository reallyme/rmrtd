// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::decode_issuance::{IssuanceEncoding, decode_request};
use crate::encode_issuance::check_message_size;
use rmrtd_core::errors::{
    CmsErrorReason, DataGroupValidationError, ErrorReason, ValidationContext,
};
use rmrtd_core::sod::trust_store::CscaTrustStore;
use rmrtd_core::validator::full::validate_encoded_issuance_request;
use rmrtd_core::{PassportValidationError, ServerChallenge};
use rmrtd_proto::{
    IssuanceErrorReason, IssuanceOutcome, IssuanceRequest, IssuanceValidationResult,
    IssuanceVerified,
};
use time::UtcDateTime;

/// Verify an issuance request against server-owned trust and challenge state.
/// This result reports evidence verification, claim digest integrity and the
/// supported identity-claim comparisons with authenticated passport data. It
/// does not authenticate `subject_public_key`, establish the document holder's
/// presence, or identify a credential subject or holder. The credential issuer
/// owns those associations and the issuance decision.
pub fn verify_issuance(
    encoding: IssuanceEncoding,
    input: &[u8],
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
    clock: impl FnMut() -> UtcDateTime,
) -> IssuanceValidationResult {
    let outcome = match decode_request(encoding, input)
        .and_then(|request| verify_request(&request, trust_store, challenge, clock))
    {
        Ok(verified) => IssuanceOutcome::from(verified),
        Err(reason) => IssuanceOutcome::Error(reason.into()),
    };
    IssuanceValidationResult {
        outcome: Some(outcome),
    }
}

fn verify_request(
    request: &IssuanceRequest,
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
    clock: impl FnMut() -> UtcDateTime,
) -> Result<IssuanceVerified, IssuanceErrorReason> {
    if request.evidence.as_option().is_none() {
        return Err(IssuanceErrorReason::MissingEvidence);
    }
    check_message_size(request).map_err(|_| IssuanceErrorReason::ResourceLimit)?;
    let report = validate_encoded_issuance_request(request, trust_store, challenge, clock)
        .map_err(map_validation_error)?;
    Ok(IssuanceVerified {
        active_authentication_verified: report.active_authentication_verified,
    })
}

fn map_validation_error(error: PassportValidationError) -> IssuanceErrorReason {
    use PassportValidationError as Passport;
    match error {
        Passport::MissingField(_) | Passport::SodMissingDataGroupHash(_) => {
            IssuanceErrorReason::MissingEvidence
        }
        Passport::ChallengeExpired { .. } => IssuanceErrorReason::ChallengeExpired,
        Passport::ChallengeReplay { .. } => IssuanceErrorReason::ChallengeReplayed,
        Passport::ChallengeSessionMismatch { .. } => IssuanceErrorReason::ChallengeMismatch,
        Passport::ChallengeVerification(
            ErrorReason::IntegrityVerificationFailed | ErrorReason::IntegrityHashMismatch,
        ) => IssuanceErrorReason::ChallengeMismatch,
        Passport::ClaimsDigestMismatch
        | Passport::FingerprintDigestMismatch
        | Passport::SodDataGroupHashMismatch { .. } => IssuanceErrorReason::IntegrityFailure,
        Passport::SignedSecurityObject(reason) => match reason {
            CmsErrorReason::Size => IssuanceErrorReason::ResourceLimit,
            CmsErrorReason::Trust
            | CmsErrorReason::Time
            | CmsErrorReason::Revoked
            | CmsErrorReason::RevocationUnknown => IssuanceErrorReason::TrustFailure,
            CmsErrorReason::Signature
            | CmsErrorReason::MessageDigest
            | CmsErrorReason::DataGroupDigest
            | CmsErrorReason::DigestMismatch => IssuanceErrorReason::IntegrityFailure,
            CmsErrorReason::DigestAlgorithm
            | CmsErrorReason::SignatureAlgorithm
            | CmsErrorReason::AlgorithmPolicy => IssuanceErrorReason::Unsupported,
            CmsErrorReason::Allocation | CmsErrorReason::Arithmetic => {
                IssuanceErrorReason::InternalFailure
            }
            _ => IssuanceErrorReason::InvalidEvidence,
        },
        Passport::TrustStoreEmpty
        | Passport::DataGroupValidation {
            source: DataGroupValidationError::SodTrustPrecheck(ValidationContext::TrustStoreIsEmpty),
            ..
        } => IssuanceErrorReason::TrustFailure,
        Passport::DataGroupValidation {
            source: DataGroupValidationError::LengthAboveMaximum { .. },
            ..
        } => IssuanceErrorReason::ResourceLimit,
        Passport::CmsVerification(_)
        | Passport::CmsVerificationContext { .. }
        | Passport::CmsVerificationAlgorithmContext { .. } => IssuanceErrorReason::TrustFailure,
        Passport::HashAlgorithmUnsupported(_)
        | Passport::UnsupportedSodDigestAlgorithm(_)
        | Passport::UnsupportedCipherAlgorithm(_)
        | Passport::UnsupportedMappingType(_)
        | Passport::UnsupportedRequest(_) => IssuanceErrorReason::Unsupported,
        Passport::InvalidField { reason, .. }
        | Passport::Validation(reason)
        | Passport::CborDecode(reason)
        | Passport::ActiveAuthentication(reason)
        | Passport::ChallengeVerification(reason) => match reason {
            ErrorReason::SizeViolation => IssuanceErrorReason::ResourceLimit,
            ErrorReason::MissingData => IssuanceErrorReason::MissingEvidence,
            ErrorReason::UnsupportedOperation => IssuanceErrorReason::Unsupported,
            ErrorReason::IntegrityHashMismatch | ErrorReason::IntegrityVerificationFailed => {
                IssuanceErrorReason::IntegrityFailure
            }
            ErrorReason::ExternalDependencyFailure | ErrorReason::InternalInvariantViolation => {
                IssuanceErrorReason::InternalFailure
            }
            _ => IssuanceErrorReason::InvalidEvidence,
        },
        Passport::CborEncode(_) | Passport::JsonEncode(_) | Passport::ChallengeGeneration(_) => {
            IssuanceErrorReason::InternalFailure
        }
        _ => IssuanceErrorReason::InvalidEvidence,
    }
}
