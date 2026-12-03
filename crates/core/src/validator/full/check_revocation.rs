// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::sod_signature::{extract_document_signing_certificate_summary, inspect_verified_sod_at};
use crate::errors::{
    CmsErrorReason, CrlFreshness, DscResolutionMethod, IssuerHashSha256, PassportValidationError,
    RevocationIndeterminateReason, RevocationStatus, SkiBytes,
};
use crate::read_issuance_evidence::require_evidence;
use crate::sod::{signed_data::CrlCheck, trust_store::CscaTrustStore};
use rmrtd_crypto::x509::X509CertificateSummary;
use rmrtd_proto::IssuanceRequest;
use std::path::Path;
use time::UtcDateTime;

#[derive(Debug, Clone)]
pub struct CertificateRevocationCheckReport {
    pub certificate_revoked: bool,
    pub revocation_status: RevocationStatus,
    pub revocation_reason: Option<RevocationIndeterminateReason>,
    pub dsc_resolution_method: Option<DscResolutionMethod>,
    pub dsc_ski: Option<SkiBytes>,
    pub crl_issuer_hash: Option<IssuerHashSha256>,
    pub crl_used: bool,
    pub crl_freshness: Option<CrlFreshness>,
    pub document_signing_certificate: Option<X509CertificateSummary>,
    pub country_signing_certificate: Option<X509CertificateSummary>,
    pub revocation_trust_anchor_count: usize,
}

pub fn check_document_signing_certificate_revocation_with_trust_store(
    request: &IssuanceRequest,
    revocation_store: &CscaTrustStore,
) -> Result<CertificateRevocationCheckReport, PassportValidationError> {
    let sod_bytes = require_evidence(request)?.sod.as_slice();
    check_document_signing_certificate_revocation_for_sod_with_trust_store(
        sod_bytes,
        revocation_store,
    )
}

pub fn check_document_signing_certificate_revocation_with_master_list(
    request: &IssuanceRequest,
    revocation_list_pem_path: &Path,
) -> Result<CertificateRevocationCheckReport, PassportValidationError> {
    let revocation_store = CscaTrustStore::load_from_pem_file(revocation_list_pem_path)?;
    check_document_signing_certificate_revocation_with_trust_store(request, &revocation_store)
}

pub fn check_document_signing_certificate_revocation_with_default_master_list(
    request: &IssuanceRequest,
) -> Result<CertificateRevocationCheckReport, PassportValidationError> {
    let revocation_store = CscaTrustStore::load_default_master_list()?;
    check_document_signing_certificate_revocation_with_trust_store(request, &revocation_store)
}

pub fn check_document_signing_certificate_revocation_for_sod_with_trust_store(
    sod_file_bytes: &[u8],
    revocation_store: &CscaTrustStore,
) -> Result<CertificateRevocationCheckReport, PassportValidationError> {
    check_document_signing_certificate_revocation_for_sod_with_trust_store_at(
        sod_file_bytes,
        revocation_store,
        UtcDateTime::now().unix_timestamp(),
    )
}

/// Check an authenticated SOD signer at a caller-supplied verifier time.
/// Missing or expired evidence yields an indeterminate status.
pub fn check_document_signing_certificate_revocation_for_sod_with_trust_store_at(
    sod_file_bytes: &[u8],
    revocation_store: &CscaTrustStore,
    at_unix_seconds: i64,
) -> Result<CertificateRevocationCheckReport, PassportValidationError> {
    let mut report = CertificateRevocationCheckReport {
        certificate_revoked: false,
        revocation_status: RevocationStatus::Indeterminate,
        revocation_reason: None,
        dsc_resolution_method: None,
        dsc_ski: None,
        crl_issuer_hash: None,
        crl_used: false,
        crl_freshness: None,
        document_signing_certificate: None,
        country_signing_certificate: None,
        revocation_trust_anchor_count: revocation_store.len(),
    };
    match inspect_verified_sod_at(sod_file_bytes, revocation_store, at_unix_seconds) {
        Ok((mut verified, issuer_hash, check)) => {
            report.document_signing_certificate = verified.document_signing_certificate.take();
            report.country_signing_certificate = verified.country_signing_certificate.take();
            match check {
                CrlCheck::Unavailable => {
                    report.revocation_reason = Some(RevocationIndeterminateReason::CrlUnavailable);
                }
                CrlCheck::OutOfDate(freshness) => {
                    report.revocation_reason = Some(RevocationIndeterminateReason::CrlStale);
                    report.crl_issuer_hash = Some(issuer_hash);
                    report.crl_freshness = Some(freshness);
                }
                CrlCheck::Current { revoked } => {
                    report.certificate_revoked = revoked;
                    report.revocation_status = if revoked {
                        RevocationStatus::Revoked
                    } else {
                        RevocationStatus::NotRevoked
                    };
                    report.crl_issuer_hash = Some(issuer_hash);
                    report.crl_freshness = Some(CrlFreshness::Fresh);
                    report.crl_used = true;
                }
            }
        }
        Err(PassportValidationError::SignedSecurityObject(
            CmsErrorReason::Trust | CmsErrorReason::Time,
        )) => {
            report.revocation_reason = Some(RevocationIndeterminateReason::DscResolutionFailed);
            report.document_signing_certificate =
                extract_document_signing_certificate_summary(sod_file_bytes)?;
        }
        Err(error) => return Err(error),
    }
    Ok(report)
}

pub fn has_cert_been_revoked_for_sod_with_trust_store(
    sod_file_bytes: &[u8],
    revocation_store: &CscaTrustStore,
) -> Result<bool, PassportValidationError> {
    definite_status(
        check_document_signing_certificate_revocation_for_sod_with_trust_store(
            sod_file_bytes,
            revocation_store,
        )?,
    )
}

pub fn has_cert_been_revoked_with_trust_store(
    request: &IssuanceRequest,
    revocation_store: &CscaTrustStore,
) -> Result<bool, PassportValidationError> {
    definite_status(
        check_document_signing_certificate_revocation_with_trust_store(request, revocation_store)?,
    )
}

pub fn has_cert_been_revoked_with_master_list(
    request: &IssuanceRequest,
    revocation_list_pem_path: &Path,
) -> Result<bool, PassportValidationError> {
    definite_status(
        check_document_signing_certificate_revocation_with_master_list(
            request,
            revocation_list_pem_path,
        )?,
    )
}

pub fn has_cert_been_revoked_with_default_master_list(
    request: &IssuanceRequest,
) -> Result<bool, PassportValidationError> {
    definite_status(
        check_document_signing_certificate_revocation_with_default_master_list(request)?,
    )
}

fn definite_status(
    report: CertificateRevocationCheckReport,
) -> Result<bool, PassportValidationError> {
    match report.revocation_status {
        RevocationStatus::Revoked => Ok(true),
        RevocationStatus::NotRevoked => Ok(false),
        RevocationStatus::Indeterminate => Err(PassportValidationError::RevocationIndeterminate {
            reason: report
                .revocation_reason
                .unwrap_or(RevocationIndeterminateReason::PolicyDenied),
        }),
    }
}

#[cfg(test)]
#[path = "tests/test_revocation.rs"]
mod tests;
