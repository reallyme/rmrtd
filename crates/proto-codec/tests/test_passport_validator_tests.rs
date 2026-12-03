// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::{PaceInfo, PassportValidationError};
use rmrtd_proto::{ClaimInput, PassportEvidence};
use sha2::{Digest, Sha256};

#[path = "../../core/tests/fixtures/issuance/build_claim_input.rs"]
mod issuance_fixture;

fn sample_input() -> ClaimInput {
    issuance_fixture::build_claim_input(Sha256::digest(sample_valid_dg2()).to_vec())
}

fn sample_evidence() -> PassportEvidence {
    let com = [
        0x60_u8, 0x18, 0x5F, 0x01, 0x04, b'0', b'1', b'0', b'7', 0x5F, 0x36, 0x06, b'0', b'6',
        b'0', b'0', b'0', b'0', 0x5C, 0x06, 0x61, 0x75, 0x6B, 0x6C, 0x6E, 0x6F,
    ];
    let sod = [0x77_u8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01];
    let dg1 = sample_valid_dg1();
    let dg2 = sample_valid_dg2();
    let dg15 = include_bytes!("../../../vectors/active_authentication/rsa_2048_dg15.der");

    PassportEvidence {
        com: Some(com.to_vec().into()),
        card_access: None,
        sod: sod.to_vec().into(),
        dg1: dg1.into(),
        dg2: dg2.into(),
        dg11: None,
        dg12: None,
        dg14: None,
        dg15: Some(dg15.to_vec().into()),
        aa_signature: None,
        auth_data: None,
        ca_proof: Default::default(),
    }
}

fn sample_evidence_with_signed_data_oid() -> PassportEvidence {
    let mut evidence = sample_evidence();
    evidence.sod = include_bytes!("../../core/tests/fixtures/issuance/signed_sod.der")
        .to_vec()
        .into();
    evidence
}

fn sample_valid_dg1() -> Vec<u8> {
    let mut mrz = vec![b'<'; 88];
    mrz[0..2].copy_from_slice(b"P<");
    mrz[2..5].copy_from_slice(b"UTO");
    mrz[5..44].copy_from_slice(b"ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<");
    mrz[44..53].copy_from_slice(b"L898902C3");
    mrz[53] = b'6';
    mrz[54..57].copy_from_slice(b"UTO");
    mrz[57..63].copy_from_slice(b"740812");
    mrz[63] = b'2';
    mrz[64] = b'F';
    mrz[65..71].copy_from_slice(b"120415");
    mrz[71] = b'9';
    mrz[72..86].copy_from_slice(b"ZE184226B<<<<<");
    mrz[86] = b'1';
    mrz[87] = b'0';

    let mut dg1 = vec![0x61_u8, 0x5B, 0x5F, 0x1F, 0x58];
    dg1.extend_from_slice(&mrz);
    dg1
}

// Static, bounded legacy fixture builders return Vec. A construction failure
// must fail the test immediately, rather than substitute an invalid fixture.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = tag
        .iter()
        .try_fold(0_u32, |number, byte| {
            number
                .checked_mul(256)
                .and_then(|n| n.checked_add(u32::from(*byte)))
        })
        .expect("fixed test identifier fits u32");
    rmrtd_core::dg::encoding::encode_lds_envelope(identifier, value)
        .expect("bounded static test envelope")
        .to_vec()
}

fn encode_der_length(len: usize) -> Vec<u8> {
    if len <= 0x7F {
        return vec![len as u8];
    }

    let bytes = len.to_be_bytes();
    let mut first_non_zero = 0_usize;
    while first_non_zero < bytes.len() && bytes[first_non_zero] == 0 {
        first_non_zero += 1;
    }
    let used = &bytes[first_non_zero..];
    let mut out = Vec::with_capacity(1 + used.len());
    out.push(0x80 | (used.len() as u8));
    out.extend_from_slice(used);
    out
}

fn oid_tlv(oid: &str) -> Result<Vec<u8>, PassportValidationError> {
    let arcs = oid
        .split('.')
        .map(|part| {
            part.parse::<u32>()
                .map_err(|_| PassportValidationError::InvalidField {
                    field: rmrtd_core::errors::ValidationContext::TestOid,
                    reason: rmrtd_core::errors::ErrorReason::InvalidInput,
                })
        })
        .collect::<Result<Vec<_>, _>>()?;

    if arcs.len() < 2 {
        return Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestOid,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        });
    }

    let first_value = arcs[0]
        .checked_mul(40)
        .and_then(|value| value.checked_add(arcs[1]))
        .ok_or(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestOid,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        })?;
    if first_value > u8::MAX as u32 {
        return Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestOid,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        });
    }

    let mut encoded = Vec::new();
    encoded.push(first_value as u8);
    for arc in arcs.iter().skip(2) {
        let mut segments = Vec::new();
        let mut value = *arc;
        segments.push((value & 0x7F) as u8);
        value >>= 7;
        while value > 0 {
            segments.push(((value & 0x7F) as u8) | 0x80);
            value >>= 7;
        }
        segments.reverse();
        encoded.extend_from_slice(&segments);
    }

    Ok(tlv(&[0x06], &encoded))
}

fn integer_tlv(value: u8) -> Vec<u8> {
    tlv(&[0x02], &[value])
}

fn sample_card_access_with_pace() -> Result<Vec<u8>, PassportValidationError> {
    let pace_oid = oid_tlv(PaceInfo::ID_PACE_ECDH_IM_AES_CBC_CMAC_192)?;
    let pace_version = integer_tlv(2);
    let pace_parameter_id = integer_tlv(11);

    let mut security_info = Vec::new();
    security_info.extend_from_slice(&pace_oid);
    security_info.extend_from_slice(&pace_version);
    security_info.extend_from_slice(&pace_parameter_id);

    let sequence = tlv(&[0x30], &security_info);
    let mut card_access = Vec::new();
    card_access.push(0x31);
    card_access.extend_from_slice(&encode_der_length(sequence.len()));
    card_access.extend_from_slice(&sequence);
    Ok(card_access)
}

fn sample_valid_dg2() -> Vec<u8> {
    let mut iso_payload = vec![
        0x46, 0x41, 0x43, 0x00, // FAC\0
        0x30, 0x31, 0x30, 0x00, // versionNumber
        0x00, 0x00, 0x04, 0x2E, // total record length
        0x00, 0x01, // numberOfFacialImages
        0x00, 0x00, 0x04, 0x20, // facialRecordDataLength
        0x00, 0x00, // nrFeaturePoints
        0x01, // gender
        0x01, // eyeColor
        0x01, // hairColor
        0x00, 0x00, 0x00, // featureMask
        0x00, 0x00, // expression
        0x00, 0x00, 0x00, // poseAngle
        0x00, 0x00, 0x00, // poseAngleUncertainty
        0x00, // faceImageType
        0x01, // imageDataType
        0x00, 0x80, // imageWidth
        0x00, 0xA0, // imageHeight
        0x01, // imageColorSpace
        0x02, // sourceType
        0x00, 0x01, // deviceType
        0x00, 0x00, // quality
        0xFF, 0x4F, 0xFF, 0x51, // JPEG2000 codestream header
    ];
    iso_payload.extend_from_slice(&vec![0x00; 1020]);

    let biometric_block = tlv(&[0x5F, 0x2E], &iso_payload);
    let header = tlv(&[0xA1], &[0x87, 2, 1, 1, 0x88, 2, 0, 8]);

    let mut big_value = Vec::with_capacity(header.len() + biometric_block.len());
    big_value.extend_from_slice(&header);
    big_value.extend_from_slice(&biometric_block);
    let biometric_info_group = tlv(&[0x7F, 0x60], &big_value);

    let nr_images = tlv(&[0x02], &[0x01]);
    let mut face_record_value = Vec::with_capacity(nr_images.len() + biometric_info_group.len());
    face_record_value.extend_from_slice(&nr_images);
    face_record_value.extend_from_slice(&biometric_info_group);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);
    tlv(&[0x75], &face_record)
}

#[path = "passport_validator_tests/test_cases_1.rs"]
mod cases_1;
#[path = "passport_validator_tests/test_cases_2.rs"]
mod cases_2;
