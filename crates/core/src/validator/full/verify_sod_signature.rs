// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::SodCmsArtifacts;
use crate::errors::{CmsErrorReason, IssuerHashSha256, PassportValidationError};
use crate::sod::signed_data::{
    CmsDigest, CmsPolicy, CrlCheck, HostCmsCrls, HostCmsCrypto, SignedData,
};
use crate::sod::trust_store::CscaTrustStore;
use openssl::x509::X509;
use rmrtd_crypto::x509::X509CertificateSummary;
use rmrtd_crypto::x509_path::DocumentSignerTrust;
use std::cmp::Ordering;

// Apply a local freshness ceiling based on the CRL publication interval
// in Doc 9303-12 §4.1.5. The CRL's signed nextUpdate can expire earlier.
const MAX_CRL_AGE_SECONDS: u64 = 90 * 24 * 60 * 60;

pub(super) fn verify_sod_at(
    raw: &[u8],
    store: &CscaTrustStore,
    at: i64,
) -> Result<SodCmsArtifacts, PassportValidationError> {
    let (artifacts, _, crl) = inspect_verified_sod_at(raw, store, at)?;
    match crl {
        CrlCheck::Current { revoked: false } => Ok(artifacts),
        CrlCheck::Current { revoked: true } => Err(CmsErrorReason::Revoked.into()),
        CrlCheck::Unavailable | CrlCheck::OutOfDate(_) => {
            Err(CmsErrorReason::RevocationUnknown.into())
        }
    }
}

pub(super) fn inspect_verified_sod_at(
    raw: &[u8],
    store: &CscaTrustStore,
    at: i64,
) -> Result<(SodCmsArtifacts, IssuerHashSha256, CrlCheck), PassportValidationError> {
    if store.is_empty() {
        return Err(PassportValidationError::TrustStoreEmpty);
    }
    let owner = SignedData::parse_sod(raw)?;
    let view = owner.view()?;
    let verified = view.verify_signature(&HostCmsCrypto, CmsPolicy::default())?;
    let lds = crate::sod::lds::LdsSecurityObjectView::parse(verified.content())?;
    // A strong CMS signature can still enclose legacy DG hashes. Issuance
    // applies the same digest policy to the hashes that bind the passport data.
    if lds.algorithm() == CmsDigest::Sha1 {
        return Err(CmsErrorReason::AlgorithmPolicy.into());
    }
    let anchors = candidate_anchors(store, verified.signer_certificate(), view.certificates())?;
    let path = DocumentSignerTrust::new(&anchors)?.validate(
        verified.signer_certificate(),
        view.certificates(),
        at,
    )?;
    let issuer_hash = crate::validator::truststore::dn::issuer_hash_from_certificate_der(
        verified.signer_certificate(),
    )?;
    let candidates = store.crls_for_issuer(issuer_hash);
    let crl = if candidates.is_empty() {
        CrlCheck::Unavailable
    } else {
        let mut refs = Vec::new();
        refs.try_reserve_exact(candidates.len())
            .map_err(|_| CmsErrorReason::Allocation)?;
        refs.extend(candidates.iter().map(crate::SensitiveBytes::as_slice));
        HostCmsCrls::new(&refs, MAX_CRL_AGE_SECONDS)?.verify_status(
            verified.signer_certificate(),
            path.issuer(),
            at,
        )?
    };

    let document_signing_certificate = Some(X509CertificateSummary::from_der(
        verified.signer_certificate(),
    )?);
    let mut country_signing_certificate = None;
    for anchor in anchors {
        let digest = rmrtd_crypto::primitives::sha256(anchor);
        if rmrtd_crypto::ct_eq(digest.as_bytes(), path.anchor_sha256()) {
            country_signing_certificate = Some(X509CertificateSummary::from_der(anchor)?);
            break;
        }
    }
    let artifacts = SodCmsArtifacts {
        lds_security_object_der: crate::sod::signed_data::owned::copy(verified.content())?,
        document_signing_certificate,
        country_signing_certificate,
    };
    Ok((artifacts, issuer_hash, crl))
}

fn candidate_anchors<'a>(
    store: &'a CscaTrustStore,
    signer: &[u8],
    embedded: &[&[u8]],
) -> Result<Vec<&'a [u8]>, CmsErrorReason> {
    let signer = X509::from_der(signer).map_err(|_| CmsErrorReason::Certificate)?;
    let mut intermediates = Vec::new();
    intermediates
        .try_reserve_exact(embedded.len())
        .map_err(|_| CmsErrorReason::Allocation)?;
    for raw in embedded {
        intermediates.push(X509::from_der(raw).map_err(|_| CmsErrorReason::Certificate)?);
    }
    let mut anchors = Vec::new();
    for candidate in &store.certificates {
        let cert = X509::from_der(&candidate.der).map_err(|_| CmsErrorReason::Trust)?;
        let subject = cert.subject_name();
        // Narrow a multinational master list before applying the bounded path
        // builder. Name matching locates candidates; it grants no trust.
        for child in std::iter::once(&signer).chain(&intermediates) {
            if subject
                .try_cmp(child.issuer_name())
                .map_err(|_| CmsErrorReason::Trust)?
                == Ordering::Equal
            {
                anchors
                    .try_reserve(1)
                    .map_err(|_| CmsErrorReason::Allocation)?;
                anchors.push(candidate.der.as_slice());
                break;
            }
        }
    }
    Ok(anchors)
}

pub(super) fn extract_document_signing_certificate_summary(
    raw: &[u8],
) -> Result<Option<X509CertificateSummary>, PassportValidationError> {
    let owner = SignedData::parse_sod(raw)?;
    Ok(Some(X509CertificateSummary::from_der(
        owner.view()?.signer_certificate(),
    )?))
}
