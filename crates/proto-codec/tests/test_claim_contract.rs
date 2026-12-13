// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::ErrorReason;
use rmrtd_core::models::ParsedClaimValue;
use rmrtd_core::{PassportValidationError, build_proto_claims_record_at, parse_claims_cbor};
use rmrtd_proto::{ClaimInput, ClaimRecord, IssuanceRequest};
use rmrtd_proto_codec::{IssuanceEncoding, build_issuance_from_claims, encode_issuance_request};
use sha2::{Digest, Sha256};
use time::{Date, Month};
use zeroize::ZeroizeOnDrop;

#[path = "../../core/tests/fixtures/issuance/build_claim_input.rs"]
mod fixture;

const CLAIMS: &[u8] = include_bytes!("../../core/tests/fixtures/issuance/claims.cbor");
const FINGERPRINT: &[u8] = include_bytes!("../../core/tests/fixtures/issuance/fingerprint.cbor");

#[test]
fn issued_claim_record_preserves_frozen_digests_and_presence() -> Result<(), PassportValidationError>
{
    let date = Date::from_calendar_date(2026, Month::July, 3).map_err(|_| {
        PassportValidationError::Validation(ErrorReason::InternalInvariantViolation)
    })?;
    let mut input = claim_input(b"synthetic photo");
    input.id_place_of_birth = None;
    let (record, artifacts) = build_proto_claims_record_at(input, date)?;
    let bytes = codec_proto::encode_protobuf(&record)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::EncodeFailed))?;
    let decoded: ClaimRecord = codec_proto::decode_protobuf(&bytes)
        .map_err(|_| PassportValidationError::Validation(ErrorReason::DecodeFailed))?;
    assert_eq!(decoded, record);
    let Some(input) = decoded.input.as_option() else {
        return Err(PassportValidationError::Validation(
            ErrorReason::MissingData,
        ));
    };
    assert!(input.id_place_of_birth.is_none());
    let Some(derived) = decoded.derivations.as_option() else {
        return Err(PassportValidationError::Validation(
            ErrorReason::MissingData,
        ));
    };
    assert_eq!(
        derived.fingerprint_digest.as_slice(),
        artifacts.fingerprint_cbor_sha256
    );
    let claims = parse_claims_cbor(&artifacts.claims_cbor)?;
    assert_eq!(claims.get(&8), Some(&ParsedClaimValue::Null));
    assert_eq!(
        claims.get(&20),
        Some(&ParsedClaimValue::Bool(derived.over_13))
    );
    assert_eq!(
        claims.get(&25),
        Some(&ParsedClaimValue::Bool(derived.over_21))
    );
    assert_eq!(
        claims.get(&108),
        Some(&ParsedClaimValue::Bytes(
            derived.claims_digest.as_slice().to_vec()
        ))
    );

    let mut invalid = claim_input(b"synthetic photo");
    invalid.pass_dg2_hash.clear();
    assert!(matches!(
        build_proto_claims_record_at(invalid, date),
        Err(PassportValidationError::InvalidHashLength { .. })
    ));
    Ok(())
}

#[test]
fn claim_profile_preserves_integer_bounds_and_typed_rejections()
-> Result<(), PassportValidationError> {
    let claims = parse_claims_cbor(&[0xa2, 0x01, 0x20, 0x02, 0x18, 0xff])?;
    assert_eq!(claims.get(&1), Some(&ParsedClaimValue::Int(-1)));
    assert_eq!(claims.get(&2), Some(&ParsedClaimValue::Int(255)));
    let invalid = [
        (
            &[0xa2, 0x01, 0xf4, 0x01, 0xf5][..],
            ErrorReason::StructuralViolation,
        ),
        (&[0xa1, 0x20, 0xf4], ErrorReason::InvalidInput),
        (&[0xa1, 0x01, 0x80], ErrorReason::UnsupportedOperation),
        (
            &[0xa1, 0x01, 0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0],
            ErrorReason::InvalidInput,
        ),
        (&[0xa0, 0x00], ErrorReason::InvalidInput),
        (&[0xa1, 0x01], ErrorReason::DecodeFailed),
    ];
    for (bytes, expected) in invalid {
        assert!(
            matches!(parse_claims_cbor(bytes), Err(PassportValidationError::CborDecode(reason)) if reason == expected)
        );
    }
    Ok(())
}

#[test]
fn generated_claims_produce_the_frozen_cbor_preimages() -> Result<(), PassportValidationError> {
    let date = Date::from_calendar_date(2026, Month::July, 3).map_err(|_| {
        PassportValidationError::Validation(ErrorReason::InternalInvariantViolation)
    })?;
    let wire: IssuanceRequest = codec_proto::decode_protobuf(include_bytes!(
        "../../core/tests/fixtures/issuance/request.binpb"
    ))
    .map_err(|_| PassportValidationError::Validation(ErrorReason::DecodeFailed))?;
    let evidence = wire
        .evidence
        .as_option()
        .ok_or(PassportValidationError::Validation(
            ErrorReason::MissingData,
        ))?;
    let input = claim_input(&evidence.dg2);
    let subject_key: &[u8; 33] = wire
        .subject_public_key
        .as_slice()
        .try_into()
        .map_err(|_| PassportValidationError::Validation(ErrorReason::InvalidLength))?;
    let (generated, artifacts) = build_issuance_from_claims(
        wire.session_id.as_str(),
        wire.credential_type.as_str(),
        subject_key,
        &input,
        evidence.clone(),
        wire.challenge_proof.as_option().cloned(),
        date,
    )?;
    for encoding in [IssuanceEncoding::Protobuf, IssuanceEncoding::ProtoJson] {
        let encode = |request| {
            encode_issuance_request(encoding, request)
                .map_err(|_| PassportValidationError::Validation(ErrorReason::EncodeFailed))
        };
        assert_eq!(encode(&generated)?.as_slice(), encode(&wire)?.as_slice());
    }
    assert_eq!(artifacts.claims_cbor, CLAIMS);
    assert_eq!(artifacts.fingerprint_cbor, FINGERPRINT);
    fn erases<T: ZeroizeOnDrop>() {}
    erases::<ClaimInput>();
    erases::<rmrtd_core::ClaimsCborArtifacts>();
    Ok(())
}

fn claim_input(dg2: &[u8]) -> ClaimInput {
    fixture::build_claim_input(Sha256::digest(dg2).to_vec())
}
