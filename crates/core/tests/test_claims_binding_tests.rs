// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{ErrorReason, ValidationContext};
use rmrtd_core::models::ParsedClaimValue;
use rmrtd_core::{PassportValidationError, build_proto_claims_cbor_at, parse_claims_cbor};
use rmrtd_proto::ClaimInput;
use time::Date;
use time::macros::date;

fn input() -> ClaimInput {
    ClaimInput {
        id_full_name: "SYNTHETIC HOLDER".into(),
        id_given_name: "SYNTHETIC".into(),
        id_family_name: "HOLDER".into(),
        id_date_of_birth: "1990-01-02".into(),
        id_sex: "F".into(),
        id_nationality: "UTO".into(),
        id_issuing_state: "UTO".into(),
        id_place_of_birth: None,
        id_document_type: "P".into(),
        id_document_number: "L898902C3".into(),
        id_date_of_issue: "2020-01-02".into(),
        id_date_of_expiry: "2030-01-02".into(),
        pass_chip_id: vec![1; 32].into(),
        pass_dg1_hash: vec![2; 32].into(),
        pass_dg2_hash: vec![3; 32].into(),
        pass_dg11_hash: vec![4; 32].into(),
        pass_dg12_hash: vec![5; 32].into(),
        pass_doc_composite_hash: vec![6; 32].into(),
        pass_doc_number_hash: vec![7; 32].into(),
        pass_sod_signature_valid: true,
        photo_url: "https://example.invalid/photo".into(),
        photo_enc_alg: "AES-256-GCM".into(),
        photo_enc_key_ref: "synthetic-key".into(),
        photo_digest: vec![8; 32].into(),
        photo_cipher_digest: vec![9; 32].into(),
        photo_mime: "image/jpeg".into(),
    }
}

const AS_OF: Date = date!(2026 - 01 - 02);

#[test]
fn encrypted_photo_changes_claims_binding_without_changing_document_fingerprint()
-> Result<(), PassportValidationError> {
    let mut input = input();
    let original = build_proto_claims_cbor_at(&input, AS_OF)?;
    input.photo_cipher_digest.as_mut_slice()[0] ^= 1;
    let changed = build_proto_claims_cbor_at(&input, AS_OF)?;

    assert_eq!(original.fingerprint_cbor, changed.fingerprint_cbor);
    assert_eq!(
        original.fingerprint_cbor_sha256,
        changed.fingerprint_cbor_sha256
    );
    assert_eq!(original.claims.get(&203), changed.claims.get(&203));
    assert_eq!(
        changed.claims.get(&205),
        Some(&ParsedClaimValue::Bytes(
            input.photo_cipher_digest.as_slice().to_vec()
        ))
    );
    assert_ne!(original.claims.get(&205), changed.claims.get(&205));
    assert_ne!(original.claims.get(&108), changed.claims.get(&108));
    assert_ne!(original.claims_cbor, changed.claims_cbor);
    assert_ne!(original.claims_cbor_sha256, changed.claims_cbor_sha256);
    Ok(())
}

#[test]
fn encrypted_photo_digest_requires_exact_sha256_width() -> Result<(), PassportValidationError> {
    for length in [0, 31, 33] {
        let mut input = input();
        input.photo_cipher_digest = vec![0; length].into();
        assert!(matches!(
            build_proto_claims_cbor_at(&input, AS_OF),
            Err(PassportValidationError::InvalidHashLength {
                field: ValidationContext::PhotoCipherDigest,
                actual
            }) if actual == length
        ));
    }
    Ok(())
}

#[test]
fn claim_dates_require_canonical_text_and_valid_calendar_days()
-> Result<(), PassportValidationError> {
    let mut claims = input();
    claims.id_date_of_birth = "2004-02-29".into();
    let before_anniversary = build_proto_claims_cbor_at(&claims, date!(2025 - 02 - 28))?;
    let after_anniversary = build_proto_claims_cbor_at(&claims, date!(2025 - 03 - 01))?;
    assert_eq!(
        before_anniversary.claims.get(&25),
        Some(&ParsedClaimValue::Bool(false))
    );
    assert_eq!(
        after_anniversary.claims.get(&25),
        Some(&ParsedClaimValue::Bool(true))
    );
    assert_eq!(
        after_anniversary.claims.get(&4),
        Some(&ParsedClaimValue::Text("2004-02-29".into()))
    );

    for invalid in [
        "2004-2-29",
        "+2004-02-29",
        " 2004-02-29",
        "2004/02/29",
        "2003-02-29",
    ] {
        claims.id_date_of_birth = invalid.into();
        assert!(matches!(
            build_proto_claims_cbor_at(&claims, AS_OF),
            Err(PassportValidationError::InvalidField {
                field: ValidationContext::IdDateOfBirth,
                reason: ErrorReason::ParseFailed,
            })
        ));
    }
    Ok(())
}

#[test]
fn claims_reject_nonminimal_keys_even_when_the_value_is_well_formed() {
    // RFC 8949 section 4.2.1 requires the shortest argument encoding.
    assert!(parse_claims_cbor(&[0xa1, 0x01, 0x60]).is_ok());
    assert!(matches!(
        parse_claims_cbor(&[0xa1, 0x18, 0x01, 0x60]),
        Err(PassportValidationError::CborDecode(
            ErrorReason::InvalidInput
        ))
    ));
}
