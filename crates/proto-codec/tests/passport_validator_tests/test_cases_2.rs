// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    CscaTrustStore, DataGroupId, PassportValidationError, validate_request_against_claims,
    validate_request_against_claims_with_master_list,
};
use rmrtd_proto_codec::build_issuance_from_claims;
use time::macros::date;

use super::{sample_evidence, sample_evidence_with_signed_data_oid, sample_input};
#[test]
fn rejects_invalid_dg14_tag_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let invalid_dg14 = [0x6D_u8, 0x01, 0x00];
    evidence.dg14 = Some(invalid_dg14.to_vec().into());

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-dg14-invalid",
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &sample_input(),
        evidence,
        None,
        date!(2026 - 07 - 03),
    )?;

    let result = validate_request_against_claims(&request, &claims_artifacts.claims);

    let group = match result {
        Err(PassportValidationError::DataGroupValidation { group, .. }) => group,
        Err(_other) => {
            return Err(PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestAssertion,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            });
        }
        Ok(_) => {
            return Err(PassportValidationError::InvalidField {
                field: rmrtd_core::errors::ValidationContext::TestAssertion,
                reason: rmrtd_core::errors::ErrorReason::InvalidInput,
            });
        }
    };
    assert_eq!(group, DataGroupId::Dg14);
    Ok(())
}

#[test]
fn loads_trust_store_from_fixture_pem() -> Result<(), PassportValidationError> {
    let fixture_pem = include_bytes!("../../../core/tests/fixtures/test_cert.pem");
    let store = CscaTrustStore::load_from_pem_bytes(fixture_pem)?;
    assert!(!store.is_empty());
    assert!(!store.certificates[0].subject_dn.is_empty());
    assert!(!store.certificates[0].fingerprint_sha1.is_empty());
    assert!(!store.certificates[0].signature_algorithm.is_empty());
    assert!(!store.certificates[0].public_key_algorithm.is_empty());
    assert!(!store.certificates[0].not_before.is_empty());
    assert!(!store.certificates[0].not_after.is_empty());
    assert!(store.certificates[0].pem.contains("BEGIN CERTIFICATE"));
    Ok(())
}

#[test]
fn validates_request_against_claims_with_master_list() -> Result<(), PassportValidationError> {
    let pk_subject = [0x02_u8; 33];
    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-5",
        "PassportNFCCredentialV1",
        &pk_subject,
        &sample_input(),
        sample_evidence_with_signed_data_oid(),
        None,
        date!(2026 - 07 - 03),
    )?;

    let mut temp_file =
        tempfile::NamedTempFile::new().map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
    use std::io::Write;
    temp_file
        .write_all(include_bytes!("../../../core/tests/fixtures/test_cert.pem"))
        .map_err(|_| PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestSetup,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;

    let report = validate_request_against_claims_with_master_list(
        &request,
        &claims_artifacts.claims,
        temp_file.path(),
    )?;

    assert!(report.trust_anchor_count.unwrap_or(0) > 0);
    Ok(())
}
