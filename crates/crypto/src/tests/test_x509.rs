// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CertificateItem, X509CertificateSummary};
use rmrtd_types::passport::PassportValidationError;

#[test]
fn parses_x509_summary_from_pem_fixture() -> Result<(), PassportValidationError> {
    let pem = include_bytes!("../../tests/fixtures/test_cert.pem");
    let summary = X509CertificateSummary::from_pem(pem)?;
    assert!(!summary.fingerprint_sha1.is_empty());
    assert!(!summary.issuer_name.is_empty());
    assert!(!summary.subject_name.is_empty());
    assert!(!summary.serial_number.is_empty());
    assert!(!summary.signature_algorithm.is_empty());
    assert!(!summary.public_key_algorithm.is_empty());
    assert!(summary.pem.contains("BEGIN CERTIFICATE"));
    let map = summary.to_items_map();
    assert!(map.contains_key(&CertificateItem::IssuerName));
    assert!(map.contains_key(&CertificateItem::NotAfter));
    Ok(())
}
