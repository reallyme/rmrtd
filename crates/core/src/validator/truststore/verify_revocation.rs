// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{
    CrlFreshness, DscResolutionMethod, ErrorReason, PassportValidationError,
    RevocationIndeterminateReason, RevocationStatus, SerialBytes, UnixTimeSeconds,
};
use crate::sod::signed_data::{CmsRevocationProvider, CmsRevocationStatus, HostCmsCrls};
use crate::validator::truststore::crl::{CrlEntry, crl_entry_from_der};
use crate::validator::truststore::dn::issuer_hash_from_certificate_der;
use crate::validator::truststore::dsc::{DscEntry, dsc_entry_from_der};
use crate::validator::truststore::serial::serial_bytes_from_raw;
use crate::validator::truststore::ski::{
    extract_aki_from_certificate_der, extract_ski_from_certificate_der,
};
use crate::validator::truststore::store::IcaoTruststore;
use rmrtd_crypto::x509_path::DocumentSignerTrust;
use x509_parser::prelude::parse_x509_certificate;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RevocationPolicyMode {
    Strict,
    AllowIndeterminate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RevocationPolicy {
    pub mode: RevocationPolicyMode,
    pub max_crl_age_seconds: u64,
    pub allow_missing_next_update: bool,
}

pub fn resolve_dsc_for_sod_signer(
    truststore: &IcaoTruststore,
    sod_signer_der: &[u8],
) -> Result<(DscEntry, DscResolutionMethod), PassportValidationError> {
    if let Some(aki) = extract_aki_from_certificate_der(sod_signer_der)?
        && let Some(entry) = truststore.dsc_by_ski.by_ski.get(&aki)
        && entry.der.as_slice() == sod_signer_der
    {
        return Ok((entry.clone(), DscResolutionMethod::ByAkiToSki));
    }

    let signer_ski = extract_ski_from_certificate_der(sod_signer_der)?;
    if let Some(entry) = truststore.dsc_by_ski.by_ski.get(&signer_ski)
        && entry.der.as_slice() == sod_signer_der
    {
        return Ok((entry.clone(), DscResolutionMethod::BySignerSkiExtension));
    }

    let (_, cert) = parse_x509_certificate(sod_signer_der).map_err(|_| {
        PassportValidationError::X509ProcessingContext {
            context: crate::errors::ValidationContext::TruststoreResolveDscParseSignerCertificate,
            reason: ErrorReason::CertificateInvalid,
        }
    })?;
    let issuer_hash = issuer_hash_from_certificate_der(sod_signer_der)?;
    let signer_serial: SerialBytes = serial_bytes_from_raw(cert.raw_serial())?;

    let mut matched: Option<DscEntry> = None;
    for candidate in truststore.dsc_by_ski.by_ski.values() {
        if candidate.issuer_hash == issuer_hash
            && candidate.serial == signer_serial
            && candidate.der.as_slice() == sod_signer_der
        {
            if matched.is_some() {
                return Err(PassportValidationError::DscResolutionAmbiguousMatch);
            }
            matched = Some(candidate.clone());
        }
    }

    if let Some(entry) = matched {
        return Ok((entry, DscResolutionMethod::ByIssuerAndSerialFallback));
    }

    Err(PassportValidationError::DscResolutionNoMatch)
}

/// Check a DSC against the applicable authenticated direct CRL and the verifier's clock.
/// The publication's serial index is advisory. Status comes from the signed CRL.
pub fn evaluate_dsc_revocation(
    truststore: &IcaoTruststore,
    dsc: &DscEntry,
    now: UnixTimeSeconds,
    policy: RevocationPolicy,
) -> Result<
    (
        RevocationStatus,
        Option<RevocationIndeterminateReason>,
        Option<CrlEntry>,
        CrlFreshness,
    ),
    PassportValidationError,
> {
    // Publication indexes only locate candidate evidence. Derive certificate
    // identity and CRL metadata from the bytes that the providers verify.
    let dsc = dsc_entry_from_der(&dsc.der)?;
    let maybe_crl = truststore.crl_by_issuer.by_issuer.get(&dsc.issuer_hash);
    let crl = if let Some(crl_entry) = maybe_crl {
        crl_entry
    } else if policy.mode == RevocationPolicyMode::Strict {
        return Err(PassportValidationError::CrlUnavailable {
            issuer_hash: dsc.issuer_hash,
        });
    } else {
        return Ok((
            RevocationStatus::Indeterminate,
            Some(RevocationIndeterminateReason::CrlUnavailable),
            None,
            CrlFreshness::Stale,
        ));
    };

    let crl = crl_entry_from_der(&crl.der)?;
    let freshness = determine_crl_freshness(
        &crl,
        now,
        policy.allow_missing_next_update,
        policy.max_crl_age_seconds,
    );
    if freshness != CrlFreshness::Fresh {
        if policy.mode == RevocationPolicyMode::Strict {
            return Err(PassportValidationError::CrlStale {
                issuer_hash: dsc.issuer_hash,
            });
        }
        return Ok((
            RevocationStatus::Indeterminate,
            Some(RevocationIndeterminateReason::CrlStale),
            Some(crl),
            freshness,
        ));
    }

    let path = validate_dsc_path(truststore, &dsc, now)?;
    let evidence = [crl.der.as_slice()];
    let status = HostCmsCrls::with_freshness_policy(
        &evidence,
        policy.max_crl_age_seconds,
        policy.allow_missing_next_update,
    )?
    .check(&dsc.der, path.issuer(), now.as_i64())?;
    match status {
        CmsRevocationStatus::Revoked => {
            return Ok((RevocationStatus::Revoked, None, Some(crl), freshness));
        }
        CmsRevocationStatus::Good => {
            return Ok((RevocationStatus::NotRevoked, None, Some(crl), freshness));
        }
        CmsRevocationStatus::Unknown => {}
    }

    if policy.mode == RevocationPolicyMode::Strict {
        return Err(PassportValidationError::RevocationIndeterminate {
            reason: RevocationIndeterminateReason::PolicyDenied,
        });
    }

    Ok((
        RevocationStatus::Indeterminate,
        Some(RevocationIndeterminateReason::PolicyDenied),
        Some(crl),
        freshness,
    ))
}

fn validate_dsc_path(
    truststore: &IcaoTruststore,
    dsc: &DscEntry,
    now: UnixTimeSeconds,
) -> Result<rmrtd_crypto::x509_path::VerifiedCertificatePath, PassportValidationError> {
    use crate::errors::CmsErrorReason;

    let (_, signer) = parse_x509_certificate(&dsc.der).map_err(|_| CmsErrorReason::Certificate)?;
    let mut candidates = Vec::new();
    for candidate in &truststore.csca_trust_store.certificates {
        let (remaining, issuer) =
            parse_x509_certificate(&candidate.der).map_err(|_| CmsErrorReason::Trust)?;
        if !remaining.is_empty() {
            return Err(CmsErrorReason::Trust.into());
        }
        if issuer.subject().as_raw() == signer.issuer().as_raw() {
            candidates
                .try_reserve(1)
                .map_err(|_| CmsErrorReason::Allocation)?;
            candidates.push(candidate.der.as_slice());
        }
    }
    // RFC 5280 §6.3.3 requires a signature from an authorized issuer. The
    // explicit CSCA trust path determines the key, even for reused issuer names.
    Ok(DocumentSignerTrust::new(&candidates)?.validate(&dsc.der, &[], now.as_i64())?)
}

fn determine_crl_freshness(
    crl: &CrlEntry,
    now: UnixTimeSeconds,
    allow_missing_next_update: bool,
    max_crl_age_seconds: u64,
) -> CrlFreshness {
    if crl.this_update > now {
        return CrlFreshness::ThisUpdateInFuture;
    }

    let age_seconds = now.as_i64().checked_sub(crl.this_update.as_i64());
    let Some(age_seconds_i64) = age_seconds else {
        return CrlFreshness::Stale;
    };
    let age_seconds_u64 = u64::try_from(age_seconds_i64).ok();
    let Some(age) = age_seconds_u64 else {
        return CrlFreshness::Stale;
    };
    if age > max_crl_age_seconds {
        return CrlFreshness::Stale;
    }

    match crl.next_update {
        Some(next_update) => {
            if now > next_update {
                CrlFreshness::Stale
            } else {
                CrlFreshness::Fresh
            }
        }
        None => {
            if allow_missing_next_update {
                CrlFreshness::Fresh
            } else {
                CrlFreshness::NextUpdateMissing
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/test_revocation.rs"]
mod tests;
