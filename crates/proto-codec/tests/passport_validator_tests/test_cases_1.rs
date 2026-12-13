// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{
    DataGroupId, PassportValidationError, parse_claims_cbor, validate_mrz_check_digit,
    validate_request_against_claims,
};
use rmrtd_proto::ActiveAuthenticationProof;
use rmrtd_proto_codec::build_issuance_from_claims;
use time::macros::date;

use super::{sample_card_access_with_pace, sample_evidence, sample_input};
#[test]
fn issuance_preserves_frozen_passport_bytes_and_claim_preimages()
-> Result<(), PassportValidationError> {
    let (request, claims_artifacts) = build_issuance_from_claims(
        "synthetic-issuance-wire",
        "PassportNFCCredentialV1",
        &[2_u8; 33],
        &sample_input(),
        sample_evidence(),
        None,
        date!(2026 - 07 - 03),
    )?;
    let expected: rmrtd_proto::IssuanceRequest = codec_proto::decode_protobuf(include_bytes!(
        "../../../core/tests/fixtures/issuance/request.binpb"
    ))
    .map_err(|_| {
        PassportValidationError::Validation(rmrtd_core::errors::ErrorReason::DecodeFailed)
    })?;
    assert_eq!(request, expected);
    assert_eq!(
        claims_artifacts.claims_cbor,
        include_bytes!("../../../core/tests/fixtures/issuance/claims.cbor")
    );
    assert_eq!(
        claims_artifacts.fingerprint_cbor,
        include_bytes!("../../../core/tests/fixtures/issuance/fingerprint.cbor")
    );
    Ok(())
}

#[test]
fn builds_and_parses_claims_cbor() -> Result<(), PassportValidationError> {
    let pk_subject = [0x02_u8; 33];
    let (_, claims_artifacts) = build_issuance_from_claims(
        "session-1",
        "PassportNFCCredentialV1",
        &pk_subject,
        &sample_input(),
        sample_evidence(),
        Some(ActiveAuthenticationProof {
            challenge_nonce: [0x11_u8; 32].to_vec().into(),
            challenge_signature: [0x22_u8; 64].to_vec().into(),
            signature_alg: "ES256".into(),
        }),
        date!(2026 - 07 - 03),
    )?;

    let parsed = parse_claims_cbor(&claims_artifacts.claims_cbor)?;

    assert!(parsed.contains_key(&1));
    assert!(parsed.contains_key(&108));
    assert!(parsed.contains_key(&110));
    Ok(())
}

#[test]
fn validates_request_and_digests() -> Result<(), PassportValidationError> {
    let pk_subject = [0x02_u8; 33];
    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-2",
        "PassportNFCCredentialV1",
        &pk_subject,
        &sample_input(),
        sample_evidence(),
        None,
        date!(2026 - 07 - 03),
    )?;

    let report = validate_request_against_claims(&request, &claims_artifacts.claims)?;

    assert!(report.claim_count > 0);
    assert_eq!(report.dg1_mrz_length, 88);
    assert_eq!(report.dg2_biometric_payload_length, 1070);
    assert_eq!(report.sod_signed_data_length, 5);
    assert_eq!(report.dg15_public_key_container_length, Some(294));
    assert!(!report.pace_supported);
    assert_eq!(report.lds_version, "1.7");
    assert_eq!(report.unicode_version, "6.0.0");
    assert!(report.data_groups_present.contains(&"DG1".to_string()));
    assert!(report.data_groups_present.contains(&"DG2".to_string()));
    assert!(report.data_groups_present.contains(&"DG11".to_string()));
    assert!(report.data_groups_present.contains(&"DG12".to_string()));
    assert!(report.data_groups_present.contains(&"DG14".to_string()));
    assert!(report.data_groups_present.contains(&"DG15".to_string()));
    assert!(!report.data_groups_present.contains(&"SOD".to_string()));
    Ok(())
}

#[test]
fn reports_pace_supported_when_card_access_contains_pace_info()
-> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    evidence.card_access = Some(sample_card_access_with_pace()?.to_vec().into());
    evidence.dg14 = None;

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-pace-card-access",
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &sample_input(),
        evidence,
        None,
        date!(2026 - 07 - 03),
    )?;

    let report = validate_request_against_claims(&request, &claims_artifacts.claims)?;
    assert!(report.pace_supported);
    Ok(())
}

#[test]
fn rejects_invalid_card_access_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let invalid_card_access = [0x31_u8, 0x03, 0x30, 0x02];
    evidence.card_access = Some(invalid_card_access.to_vec().into());

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-card-access-invalid",
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &sample_input(),
        evidence,
        None,
        date!(2026 - 07 - 03),
    )?;

    let result = validate_request_against_claims(&request, &claims_artifacts.claims);
    match result {
        Err(PassportValidationError::InvalidField { field, .. }) => {
            assert_eq!(
                field,
                rmrtd_core::errors::ValidationContext::NfcEvidenceCardAccess
            );
            Ok(())
        }
        Err(_other) => Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestAssertion,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        }),
        Ok(_) => Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestAssertion,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        }),
    }
}

#[test]
fn rejects_invalid_hash_length() {
    let mut bad = sample_input();
    bad.pass_chip_id = vec![0_u8; 31].into();

    let result = build_issuance_from_claims(
        "session-3",
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &bad,
        sample_evidence(),
        None,
        date!(2026 - 07 - 03),
    );

    assert!(result.is_err());
}

#[test]
fn rejects_missing_com_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    evidence.com = None;

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-com-missing",
        "PassportNFCCredentialV1",
        &[0x02_u8; 33],
        &sample_input(),
        evidence,
        None,
        date!(2026 - 07 - 03),
    )?;

    let result = validate_request_against_claims(&request, &claims_artifacts.claims);
    assert!(matches!(
        result,
        Err(PassportValidationError::MissingField(
            rmrtd_core::errors::ValidationContext::NfcEvidenceCom
        ))
    ));
    Ok(())
}

#[test]
fn rejects_invalid_dg1_tag_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let bad_dg1 = [0x62_u8, 0x03, 0x5F, 0x1F, 0x00];
    evidence.dg1 = bad_dg1.to_vec().into();

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-4",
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
    assert_eq!(group, DataGroupId::Dg1);

    Ok(())
}

#[test]
fn validates_mrz_checksum_examples() {
    assert!(validate_mrz_check_digit("L898902C<", 3));
    assert!(!validate_mrz_check_digit("L898902C<", 4));
}

#[test]
fn rejects_invalid_dg2_structure_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let invalid_dg2 = [0x75_u8, 0x02, 0x11, 0x22];
    evidence.dg2 = invalid_dg2.to_vec().into();

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-dg2-invalid",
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
    assert_eq!(group, DataGroupId::Dg2);
    Ok(())
}

#[test]
fn rejects_invalid_dg11_missing_tag_list_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let invalid_dg11 = [0x6B_u8, 0x03, 0x5F, 0x0E, 0x01];
    evidence.dg11 = Some(invalid_dg11.to_vec().into());

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-dg11-invalid",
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
    assert_eq!(group, DataGroupId::Dg11);
    Ok(())
}

#[test]
fn rejects_invalid_dg12_missing_tag_list_with_typed_error() -> Result<(), PassportValidationError> {
    let mut evidence = sample_evidence();
    let invalid_dg12 = [0x6C_u8, 0x03, 0x5F, 0x19, 0x01];
    evidence.dg12 = Some(invalid_dg12.to_vec().into());

    let (request, claims_artifacts) = build_issuance_from_claims(
        "session-dg12-invalid",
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
    assert_eq!(group, DataGroupId::Dg12);
    Ok(())
}
