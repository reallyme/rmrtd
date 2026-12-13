// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "full/verify_active_authentication.rs"]
mod active_authentication;
use active_authentication::verify_active_authentication_input;
pub use active_authentication::verify_rsa_iso9796_2_signature_with_public_key_pem;
#[path = "full/verify_sod_signature.rs"]
mod sod_signature;

#[path = "full/check_revocation.rs"]
mod revocation;
pub use revocation::{
    CertificateRevocationCheckReport,
    check_document_signing_certificate_revocation_for_sod_with_trust_store,
    check_document_signing_certificate_revocation_for_sod_with_trust_store_at,
    check_document_signing_certificate_revocation_with_default_master_list,
    check_document_signing_certificate_revocation_with_master_list,
    check_document_signing_certificate_revocation_with_trust_store,
    has_cert_been_revoked_for_sod_with_trust_store, has_cert_been_revoked_with_default_master_list,
    has_cert_been_revoked_with_master_list, has_cert_been_revoked_with_trust_store,
};
#[path = "full/validate_policy.rs"]
mod policy;
use policy::{enforce_dg14_strong_crypto_policy, enforce_session_memory_budget};
#[cfg(test)]
#[path = "full/tests/test_full.rs"]
mod tests;
use super::lds_hashes::verify_request_data_group_hashes;
use crate::challenge::{
    ChallengeKind, ServerChallenge, invalidate_challenge, mark_challenge_consumed,
    verify_request_challenge_binding,
};
use crate::dg::hash::DataGroupHash;
use crate::errors::{DataGroupId, ErrorReason, PassportValidationError};
use crate::models::PassportClaims;
use crate::read_issuance_evidence::require_evidence;
use crate::sod::trust_store::CscaTrustStore;
use crate::sod::validation as sod;
use crate::validator::request::{
    RequestValidationReport, validate_high_assurance_anti_clone_requirements,
    validate_request_against_claims,
};
use rmrtd_crypto::x509::X509CertificateSummary;
use rmrtd_proto::IssuanceRequest;
use std::path::Path;
use time::UtcDateTime;
const DG14_MAX_NESTING_DEPTH: usize = 12;
const MAX_SESSION_MEMORY: usize = 256 * 1024;

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FullPassportValidationReport {
    pub request_report: RequestValidationReport,
    pub verified_data_groups: Vec<u8>,
    pub sod_signer_subject: Option<String>,
    pub sod_signer_issuer: Option<String>,
    pub document_signing_certificate: Option<X509CertificateSummary>,
    pub country_signing_certificate: Option<X509CertificateSummary>,
    pub passport_correctly_signed: bool,
    pub document_signing_certificate_verified: bool,
    pub passport_data_not_tampered: bool,
    /// Signature validity without a server freshness claim.
    pub active_authentication_signature_valid: bool,
    /// True only after consuming an independently issued server challenge.
    pub active_authentication_verified: bool,
    pub data_group_hashes: Vec<DataGroupHash>,
}

pub fn validate_request_fully_with_master_list(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    master_list_pem_path: &Path,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_from_pem_file(master_list_pem_path)?;
    validate_request_fully_with_trust_store(request, claims, &trust_store)
}

pub fn validate_request_fully_with_default_master_list(
    request: &IssuanceRequest,
    claims: &PassportClaims,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    let trust_store = CscaTrustStore::load_default_master_list()?;
    validate_request_fully_with_trust_store(request, claims, &trust_store)
}

pub fn validate_request_fully_with_trust_store(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    validate_request_fully_with_trust_store_at(
        request,
        claims,
        trust_store,
        UtcDateTime::now().unix_timestamp(),
    )
}

/// Verify certificate validity and bind identity claims to authenticated LDS data.
/// The verifier time bounds MRZ birth years to the current year and preceding 120
/// years. A complete authenticated DG11 birth date can resolve an ambiguous century.
pub fn validate_request_fully_with_trust_store_at(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
    at_unix_seconds: i64,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    validate_issuance_input_at(request, claims, trust_store, at_unix_seconds)
}

fn validate_issuance_input_at(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
    at_unix_seconds: i64,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    let mut request_report = validate_request_against_claims(request, claims)?;

    let evidence = require_evidence(request)?;
    let sod_bytes = evidence.sod.as_slice();
    let dg1_bytes = evidence.dg1.as_slice();
    let dg2_bytes = evidence.dg2.as_slice();
    let dg11_bytes = evidence.dg11.as_deref();
    let dg12_bytes = evidence.dg12.as_deref();
    let dg14_bytes = evidence.dg14.as_deref();
    if let Some(dg14) = dg14_bytes {
        enforce_dg14_strong_crypto_policy(dg14)?;
    }

    let trust_precheck =
        sod::validate_sod_with_trust_precheck(sod_bytes, trust_store).map_err(|source| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Sod,
                source,
            }
        })?;

    request_report.sod_signed_data_length = trust_precheck.signed_data_length;
    request_report.trust_anchor_count = Some(trust_precheck.trust_anchor_count);

    let sod_artifacts = sod_signature::verify_sod_at(sod_bytes, trust_store, at_unix_seconds)?;

    let dg15_bytes = evidence.dg15.as_deref();
    enforce_session_memory_budget(&[
        sod_bytes,
        dg1_bytes,
        dg2_bytes,
        dg11_bytes.unwrap_or(&[]),
        dg12_bytes.unwrap_or(&[]),
        dg14_bytes.unwrap_or(&[]),
        dg15_bytes.unwrap_or(&[]),
    ])?;

    let mut provided_data_groups = vec![(1_u8, dg1_bytes), (2_u8, dg2_bytes)];
    if let Some(dg11) = dg11_bytes {
        provided_data_groups.push((11_u8, dg11));
    }
    if let Some(dg12) = dg12_bytes {
        provided_data_groups.push((12_u8, dg12));
    }
    if let Some(dg14) = dg14_bytes {
        provided_data_groups.push((14_u8, dg14));
    }
    if let Some(dg15) = dg15_bytes {
        provided_data_groups.push((15_u8, dg15));
    }

    let data_group_hashes = verify_request_data_group_hashes(
        evidence,
        &sod_artifacts.lds_security_object_der,
        &provided_data_groups,
    )?;

    let verifier_time = UtcDateTime::from_unix_timestamp(at_unix_seconds)
        .map_err(|_| crate::errors::CmsErrorReason::Time)?;
    super::request::identity_claims::verify_identity_claims(
        claims,
        dg1_bytes,
        dg11_bytes,
        verifier_time,
    )?;

    let active_authentication_signature_valid =
        verify_active_authentication_input(request, evidence, dg15_bytes, dg14_bytes)?;

    Ok(FullPassportValidationReport {
        request_report,
        verified_data_groups: provided_data_groups.iter().map(|(n, _)| *n).collect(),
        sod_signer_subject: sod_artifacts
            .document_signing_certificate
            .as_ref()
            .map(|summary| summary.subject_name.clone()),
        sod_signer_issuer: sod_artifacts
            .document_signing_certificate
            .as_ref()
            .map(|summary| summary.issuer_name.clone()),
        document_signing_certificate: sod_artifacts.document_signing_certificate.clone(),
        country_signing_certificate: sod_artifacts.country_signing_certificate.clone(),
        passport_correctly_signed: true,
        document_signing_certificate_verified: true,
        passport_data_not_tampered: true,
        active_authentication_signature_valid,
        active_authentication_verified: false,
        data_group_hashes,
    })
}

pub fn validate_request_fully_with_challenge_and_trust_store(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    validate_request_fully_with_challenge_and_trust_store_and_clock(
        request,
        claims,
        trust_store,
        challenge,
        UtcDateTime::now,
    )
}

/// Sample the verifier clock both before validation and when consuming its challenge.
pub fn validate_request_fully_with_challenge_and_trust_store_and_clock(
    request: &IssuanceRequest,
    claims: &PassportClaims,
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
    clock: impl FnMut() -> UtcDateTime,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    validate_challenged_request(request, trust_store, challenge, clock, || {
        Ok(std::borrow::Cow::Borrowed(claims))
    })
}

/// Parse the exact submitted claims and verify the request under the server's
/// challenge and trust policy. Claim parsing shares the evidence failure path
/// so a malformed claim cannot leave a bound AA challenge reusable.
pub fn validate_encoded_issuance_request(
    request: &IssuanceRequest,
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
    clock: impl FnMut() -> UtcDateTime,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    require_evidence(request)?;
    validate_challenged_request(request, trust_store, challenge, clock, || {
        crate::parse_claims_cbor(request.claims_cbor.as_slice()).map(std::borrow::Cow::Owned)
    })
}

fn validate_challenged_request<'a>(
    request: &IssuanceRequest,
    trust_store: &CscaTrustStore,
    challenge: &mut ServerChallenge,
    mut clock: impl FnMut() -> UtcDateTime,
    read_claims: impl FnOnce() -> Result<std::borrow::Cow<'a, PassportClaims>, PassportValidationError>,
) -> Result<FullPassportValidationReport, PassportValidationError> {
    let now = clock();
    if let Err(err) = verify_request_challenge_binding(request, challenge, now) {
        if challenge.kind == ChallengeKind::ActiveAuthentication
            || err.is_terminal_security_violation()
        {
            invalidate_challenge(challenge, now);
        }
        return Err(err);
    }

    let mut report = match read_claims().and_then(|claims| {
        validate_issuance_input_at(request, &claims, trust_store, now.unix_timestamp())
    }) {
        Ok(report) => report,
        Err(err) => {
            if challenge.kind == ChallengeKind::ActiveAuthentication
                || err.is_terminal_security_violation()
            {
                invalidate_challenge(challenge, now);
            }
            return Err(err);
        }
    };
    if let Err(err) = validate_high_assurance_anti_clone_requirements(
        request,
        report.request_report.anti_clone_policy,
    ) {
        if challenge.kind == ChallengeKind::ActiveAuthentication
            || err.is_terminal_security_violation()
        {
            invalidate_challenge(challenge, now);
        }
        return Err(err);
    }
    if challenge.kind == ChallengeKind::ActiveAuthentication
        && !report.active_authentication_signature_valid
    {
        let err = PassportValidationError::ChallengeVerification(
            ErrorReason::IntegrityVerificationFailed,
        );
        invalidate_challenge(challenge, now);
        return Err(err);
    }

    let finished = clock();
    if finished < now {
        invalidate_challenge(challenge, finished);
        return Err(PassportValidationError::ChallengeVerification(
            ErrorReason::InvalidInput,
        ));
    }
    if let Err(error) = mark_challenge_consumed(challenge, finished) {
        invalidate_challenge(challenge, finished);
        return Err(error);
    }
    report.active_authentication_verified = challenge.kind == ChallengeKind::ActiveAuthentication
        && report.active_authentication_signature_valid;
    Ok(report)
}

#[derive(Debug, Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct SodCmsArtifacts {
    lds_security_object_der: crate::memory::SensitiveBytes,
    document_signing_certificate: Option<X509CertificateSummary>,
    country_signing_certificate: Option<X509CertificateSummary>,
}

impl std::fmt::Debug for FullPassportValidationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FullPassportValidationReport([REDACTED])")
    }
}
