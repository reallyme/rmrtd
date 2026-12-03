// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "request/report.rs"]
mod report;
pub use report::{
    AntiClonePolicyMatrix, AntiClonePolicyPath, DerivedPassportIdentity, RequestValidationReport,
    determine_anti_clone_policy,
};
#[path = "request/derive_identity.rs"]
mod identity;
use identity::derive_identity_from_dg1_and_dg11;
#[path = "request/verify_claim_binding.rs"]
mod claim_binding;
pub use claim_binding::validate_mrz_check_digit;
use claim_binding::{
    claims_digest_without_tag_108, is_supported_aa_signature_alg, require_claim_bytes_len32,
};
#[path = "request/verify_identity_claims.rs"]
pub(super) mod identity_claims;
#[cfg(test)]
#[path = "request/tests/test_request.rs"]
mod tests;
use crate::cbor::claim_key;
use crate::dg::{com, dg1, dg2, dg11, dg12, dg14, dg15};
use crate::errors::{DataGroupId, ErrorReason, PassportValidationError};
use crate::models::{ParsedClaimValue, PassportClaims};
use crate::read_issuance_evidence::require_evidence;
use crate::security::CardAccess;
use crate::sod::trust_store::CscaTrustStore;
use crate::sod::validation as sod;
use rmrtd_crypto::ct_eq;
use rmrtd_crypto::primitives::sha256;
use rmrtd_proto::{ClaimTag, IssuanceRequest};
use std::path::Path;

pub fn validate_high_assurance_anti_clone_requirements(
    request: &IssuanceRequest,
    policy: AntiClonePolicyMatrix,
) -> Result<(), PassportValidationError> {
    if policy.fail_high_assurance_issuance || policy.do_dg14 || !policy.do_dg15 {
        return Err(PassportValidationError::Validation(
            ErrorReason::UnsupportedOperation,
        ));
    }
    reject_client_ca_proof(request)?;
    if request.challenge_proof.as_option().is_none() {
        return Err(PassportValidationError::MissingField(
            crate::errors::ValidationContext::ChallengeProof,
        ));
    }
    Ok(())
}

fn reject_client_ca_proof(request: &IssuanceRequest) -> Result<(), PassportValidationError> {
    // The wire proof lacks the verifier's private agreement state and an
    // authenticated response on the newly established secure channel.
    if request
        .evidence
        .as_option()
        .is_some_and(|evidence| evidence.ca_proof.as_option().is_some())
    {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::NfcEvidenceCaProof,
            reason: ErrorReason::UnsupportedOperation,
        });
    }
    Ok(())
}

pub fn validate_issuance_request(
    request: &IssuanceRequest,
) -> Result<RequestValidationReport, PassportValidationError> {
    if request.session_id.trim().is_empty() {
        return Err(PassportValidationError::MissingField(
            crate::errors::ValidationContext::SessionId,
        ));
    }
    if request.credential_type.trim().is_empty() {
        return Err(PassportValidationError::MissingField(
            crate::errors::ValidationContext::CredentialType,
        ));
    }

    if request.subject_public_key.len() != 33 {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::PkSubject,
            reason: ErrorReason::InvalidInput,
        });
    }

    let evidence = require_evidence(request)?;
    reject_client_ca_proof(request)?;
    let com_bytes = evidence
        .com
        .as_deref()
        .ok_or(PassportValidationError::MissingField(
            crate::errors::ValidationContext::NfcEvidenceCom,
        ))?;
    let sod_bytes = evidence.sod.as_slice();
    let dg1_bytes = evidence.dg1.as_slice();
    let dg2_bytes = evidence.dg2.as_slice();

    let com_result = com::validate_com(com_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Com,
            source,
        }
    })?;
    let sod_result = sod::validate_sod(sod_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Sod,
            source,
        }
    })?;
    let dg1_result = dg1::validate_dg1(dg1_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg1,
            source,
        }
    })?;
    let dg2_result = dg2::validate_dg2(dg2_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg2,
            source,
        }
    })?;

    let dg11_result = if let Some(raw_dg11) = &evidence.dg11 {
        let dg11_bytes = raw_dg11.as_slice();
        Some(dg11::validate_dg11(dg11_bytes).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg11,
                source,
            }
        })?)
    } else {
        None
    };

    let dg12_result = if let Some(raw_dg12) = &evidence.dg12 {
        let dg12_bytes = raw_dg12.as_slice();
        Some(dg12::validate_dg12(dg12_bytes).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg12,
                source,
            }
        })?)
    } else {
        None
    };

    let dg14_result = if let Some(raw_dg14) = &evidence.dg14 {
        let dg14_bytes = raw_dg14.as_slice();
        Some(dg14::validate_dg14(dg14_bytes).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg14,
                source,
            }
        })?)
    } else {
        None
    };

    let card_access_supports_pace = if let Some(raw_card_access) = &evidence.card_access {
        let card_access_bytes = raw_card_access.as_slice();
        let card_access = CardAccess::parse(card_access_bytes).map_err(|source| {
            let _ = source;
            PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::NfcEvidenceCardAccess,
                reason: ErrorReason::ParseFailed,
            }
        })?;
        card_access.pace_info().is_some()
    } else {
        false
    };

    let dg15_result = if let Some(raw_dg15) = &evidence.dg15 {
        let dg15_bytes = raw_dg15.as_slice();
        Some(dg15::validate_dg15(dg15_bytes).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg15,
                source,
            }
        })?)
    } else {
        None
    };

    if let Some(proof) = request.challenge_proof.as_option() {
        let nonce = proof.challenge_nonce.as_slice();
        let sig = proof.challenge_signature.as_slice();

        if nonce.is_empty() || sig.is_empty() {
            return Err(PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::ChallengeProof,
                reason: ErrorReason::MissingData,
            });
        }
        if !is_supported_aa_signature_alg(proof.signature_alg.as_str()) {
            return Err(PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::ChallengeProofSignatureAlg,
                reason: ErrorReason::UnsupportedOperation,
            });
        }
    }

    let derived_identity = derive_identity_from_dg1_and_dg11(&dg1_result, dg11_result.as_ref());
    let active_authentication_supported = dg15_result
        .as_ref()
        .map(|value| value.has_ecdsa_public_key || value.has_rsa_public_key)
        .unwrap_or(false);
    let dg14_supports_pace = dg14_result
        .as_ref()
        .map(|value| value.pace_info_count() > 0)
        .unwrap_or(false);
    let pace_supported = card_access_supports_pace || dg14_supports_pace;
    let chip_authentication_supported = dg14_result
        .as_ref()
        .map(|value| value.chip_authentication_public_key_info_count() > 0)
        .unwrap_or(false);
    let anti_clone_policy = determine_anti_clone_policy(
        active_authentication_supported,
        chip_authentication_supported,
    );

    Ok(RequestValidationReport {
        claim_count: 0,
        has_dg15: dg15_result.is_some(),
        has_aa_proof: request.challenge_proof.as_option().is_some(),
        active_authentication_supported,
        pace_supported,
        chip_authentication_supported,
        lds_version: com_result.version().to_string(),
        unicode_version: com_result.unicode_version().to_string(),
        data_groups_present: com_result
            .data_groups_present()
            .map(|id| id.name().to_owned())
            .collect(),
        sod_signed_data_length: sod_result.signed_data_length,
        dg1_mrz_length: dg1_result.mrz_length(),
        dg2_biometric_payload_length: dg2_result.biometric_payload_length,
        dg2_face_image_info: dg2_result.face_image_info.clone(),
        dg11_payload_length: dg11_result.as_ref().map(|value| value.payload_length()),
        dg12_payload_length: dg12_result.as_ref().map(|value| value.payload_length()),
        dg14_payload_length: dg14_result.as_ref().map(|value| value.payload_length()),
        dg15_public_key_container_length: dg15_result
            .as_ref()
            .map(|value| value.public_key_container_length),
        derived_identity,
        trust_anchor_count: None,
        anti_clone_policy,
    })
}

pub fn validate_issuance_request_with_trust_store(
    request: &IssuanceRequest,
    trust_store: &CscaTrustStore,
) -> Result<RequestValidationReport, PassportValidationError> {
    let mut report = validate_issuance_request(request)?;
    let sod_bytes = require_evidence(request)?.sod.as_slice();

    let trust_precheck =
        sod::validate_sod_with_trust_precheck(sod_bytes, trust_store).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Sod,
                source,
            }
        })?;

    report.sod_signed_data_length = trust_precheck.signed_data_length;
    report.trust_anchor_count = Some(trust_precheck.trust_anchor_count);
    Ok(report)
}

pub fn validate_issuance_request_with_master_list(
    request: &IssuanceRequest,
    master_list_pem_path: &Path,
) -> Result<RequestValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_from_pem_file(master_list_pem_path)?;
    validate_issuance_request_with_trust_store(request, &trust_store)
}

pub fn validate_issuance_request_with_default_master_list(
    request: &IssuanceRequest,
) -> Result<RequestValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_default_master_list()?;
    validate_issuance_request_with_trust_store(request, &trust_store)
}

pub fn validate_request_against_claims(
    request: &IssuanceRequest,
    claims: &PassportClaims,
) -> Result<RequestValidationReport, PassportValidationError> {
    let mut report = validate_issuance_request(request)?;
    let claims_cbor = request.claims_cbor.as_slice();
    let expected_claims_digest = request.claims_cbor_sha256.as_slice();
    let expected_fingerprint_digest = request.fingerprint_cbor_sha256.as_slice();

    let actual_claims_digest = sha256(claims_cbor);
    if !ct_eq(expected_claims_digest, actual_claims_digest.as_bytes()) {
        return Err(PassportValidationError::ClaimsDigestMismatch);
    }

    let Some(ParsedClaimValue::Bytes(claims_digest_108)) =
        claims.get(&claim_key(ClaimTag::ClaimsDigest)?)
    else {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::Claims108,
            reason: ErrorReason::MissingData,
        });
    };

    let decoded = crate::parse_claims_cbor(claims_cbor)?;
    let claims_without_108_digest = claims_digest_without_tag_108(&decoded)?;
    if !ct_eq(claims_digest_108, claims_without_108_digest.as_bytes()) {
        return Err(PassportValidationError::ClaimsDigestMismatch);
    }

    let Some(ParsedClaimValue::Bytes(fingerprint_digest_110)) =
        claims.get(&claim_key(ClaimTag::FingerprintDigest)?)
    else {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::Claims110,
            reason: ErrorReason::MissingData,
        });
    };

    if !ct_eq(fingerprint_digest_110, expected_fingerprint_digest) {
        return Err(PassportValidationError::FingerprintDigestMismatch);
    }

    if expected_fingerprint_digest.len() != 32 {
        return Err(PassportValidationError::FingerprintDigestMismatch);
    }

    let photo_plain_digest_claim = require_claim_bytes_len32(
        claims,
        claim_key(ClaimTag::PhotoDigest)?,
        crate::errors::ValidationContext::Claims203,
    )?;
    let expected_photo_plain_digest = sha256(require_evidence(request)?.dg2.as_slice());
    if !ct_eq(
        photo_plain_digest_claim,
        expected_photo_plain_digest.as_bytes(),
    ) {
        return Err(PassportValidationError::Validation(
            ErrorReason::IntegrityHashMismatch,
        ));
    }

    let _photo_cipher_digest_claim = require_claim_bytes_len32(
        claims,
        claim_key(ClaimTag::PhotoCipherDigest)?,
        crate::errors::ValidationContext::Claims205,
    )?;

    if claims != &decoded {
        return Err(PassportValidationError::ClaimsDigestMismatch);
    }
    report.claim_count = claims.len();
    Ok(report)
}

pub fn validate_request_against_claims_with_master_list(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    master_list_pem_path: &Path,
) -> Result<RequestValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_from_pem_file(master_list_pem_path)?;
    validate_request_against_claims_with_trust_store(request, claims, &trust_store)
}

pub fn validate_request_against_claims_with_default_master_list(
    request: &IssuanceRequest,
    claims: &PassportClaims,
) -> Result<RequestValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_default_master_list()?;
    validate_request_against_claims_with_trust_store(request, claims, &trust_store)
}

pub fn validate_request_against_claims_with_trust_store(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
) -> Result<RequestValidationReport, PassportValidationError> {
    let mut report = validate_request_against_claims(request, claims)?;
    let sod_bytes = require_evidence(request)?.sod.as_slice();

    let trust_precheck =
        sod::validate_sod_with_trust_precheck(sod_bytes, trust_store).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Sod,
                source,
            }
        })?;

    report.sod_signed_data_length = trust_precheck.signed_data_length;
    report.trust_anchor_count = Some(trust_precheck.trust_anchor_count);
    Ok(report)
}

impl std::fmt::Debug for DerivedPassportIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedPassportIdentity([REDACTED])")
    }
}

impl std::fmt::Debug for RequestValidationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestValidationReport([REDACTED])")
    }
}
