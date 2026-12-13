// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    check_document_signing_certificate_revocation_for_sod_with_trust_store_at, definite_status,
};
use crate::errors::{
    CmsErrorReason, CrlFreshness, PassportValidationError, RevocationIndeterminateReason,
    RevocationStatus,
};
use crate::sod::trust_store::CscaTrustStore;
use crate::validator::full::sod_signature::verify_sod_at;

const AT: i64 = 1_783_036_800;
const ROOT: &[u8] = include_bytes!("../../../../../../vectors/cms/csca.der");
const RSA: &[u8] = include_bytes!("../../../../../../vectors/cms/sod_rsa_sha256.der");
const GOOD: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_good.der");
const REVOKED: &[u8] = include_bytes!("../../../../../../vectors/cms/crl_revoked.der");
type TestResult = Result<(), PassportValidationError>;

fn store(root: &[u8]) -> Result<CscaTrustStore, PassportValidationError> {
    CscaTrustStore::load_from_pem_bytes(pem::encode(&pem::Pem::new("CERTIFICATE", root)).as_bytes())
}

#[test]
fn report_and_full_verification_use_signed_revocations() -> TestResult {
    let raw =
        crate::dg::encoding::encode_lds_envelope(0x77, RSA).map_err(|_| CmsErrorReason::Der)?;
    for (crl, status, revoked) in [
        (GOOD, RevocationStatus::NotRevoked, false),
        (REVOKED, RevocationStatus::Revoked, true),
    ] {
        let trust = store(ROOT)?.with_der_crls([crl])?;
        let report = check_document_signing_certificate_revocation_for_sod_with_trust_store_at(
            &raw, &trust, AT,
        )?;
        assert_eq!(report.revocation_status, status);
        assert_eq!(report.certificate_revoked, revoked);
        assert_eq!(report.crl_freshness, Some(CrlFreshness::Fresh));
        assert!(report.crl_used && report.crl_issuer_hash.is_some());
        assert!(report.document_signing_certificate.is_some());
        assert!(report.country_signing_certificate.is_some());
        assert_eq!(definite_status(report)?, revoked);
        let verified = verify_sod_at(&raw, &trust, AT);
        if revoked {
            assert!(matches!(
                verified,
                Err(PassportValidationError::SignedSecurityObject(
                    CmsErrorReason::Revoked
                ))
            ));
        } else {
            verified?;
        }
    }
    Ok(())
}

#[test]
fn missing_stale_untrusted_and_malformed_evidence_never_yield_false() -> TestResult {
    let raw =
        crate::dg::encoding::encode_lds_envelope(0x77, RSA).map_err(|_| CmsErrorReason::Der)?;
    let unrelated = include_bytes!("../../../../../../vectors/cms/csca_unrelated.der");
    let stale = include_bytes!("../../../../../../vectors/cms/crl_stale.der");
    for (trust, expected) in [
        (store(ROOT)?, RevocationIndeterminateReason::CrlUnavailable),
        (
            store(ROOT)?.with_der_crls([stale.as_slice()])?,
            RevocationIndeterminateReason::CrlStale,
        ),
        (
            store(unrelated)?.with_der_crls([GOOD])?,
            RevocationIndeterminateReason::DscResolutionFailed,
        ),
    ] {
        let report = check_document_signing_certificate_revocation_for_sod_with_trust_store_at(
            &raw, &trust, AT,
        )?;
        assert_eq!(report.revocation_status, RevocationStatus::Indeterminate);
        assert!(!report.crl_used);
        assert!(
            matches!(definite_status(report), Err(PassportValidationError::RevocationIndeterminate { reason }) if reason == expected)
        );
        assert!(verify_sod_at(&raw, &trust, AT).is_err());
    }
    assert!(
        crate::has_cert_been_revoked_for_sod_with_trust_store(&[0x77, 2, 0x30], &store(ROOT)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn issuance_rejects_sha1_and_invalid_crl_signatures() -> TestResult {
    let raw =
        crate::dg::encoding::encode_lds_envelope(0x77, RSA).map_err(|_| CmsErrorReason::Der)?;
    let mut corrupt = GOOD.to_vec();
    *corrupt.last_mut().ok_or(CmsErrorReason::Crl)? ^= 1;
    let trust = store(ROOT)?.with_der_crls([corrupt.as_slice()])?;
    assert!(matches!(
        check_document_signing_certificate_revocation_for_sod_with_trust_store_at(&raw, &trust, AT),
        Err(PassportValidationError::SignedSecurityObject(
            CmsErrorReason::CrlSignature
        ))
    ));
    let sha1 = include_bytes!("../../../../../../vectors/cms/sod_rsa_sha1.der");
    let raw =
        crate::dg::encoding::encode_lds_envelope(0x77, sha1).map_err(|_| CmsErrorReason::Der)?;
    assert!(matches!(
        verify_sod_at(&raw, &store(ROOT)?.with_der_crls([GOOD])?, AT),
        Err(PassportValidationError::SignedSecurityObject(
            CmsErrorReason::AlgorithmPolicy
        ))
    ));
    Ok(())
}
