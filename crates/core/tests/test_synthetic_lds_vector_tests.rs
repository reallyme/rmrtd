// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
#[path = "common/mod.rs"]
mod common;

use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::ValidationContext;
use rmrtd_core::memory::SensitiveBytes;
use rmrtd_core::{
    DataGroupId, DataGroupValidationError, DataGroupValidationResult, PassportValidationError,
    parse_data_group,
};
use secrecy::ExposeSecret;

const MRZ: &str = concat!(
    "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
    "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
);

fn synthetic_dg1() -> Result<SensitiveBytes, PassportValidationError> {
    let map_error = |source| PassportValidationError::DataGroupValidation {
        group: DataGroupId::Dg1,
        source,
    };
    let contents = encode_lds_envelope(0x5F1F, MRZ.as_bytes()).map_err(map_error)?;
    encode_lds_envelope(0x61, &contents).map_err(map_error)
}

fn parse_fixture(
    raw: &[u8],
    group: DataGroupId,
) -> Result<DataGroupValidationResult, PassportValidationError> {
    let parsed = parse_data_group(raw)
        .map_err(|source| PassportValidationError::DataGroupValidation { group, source })?;
    assert_eq!(parsed.kind, group);
    Ok(parsed.result)
}

#[test]
fn synthetic_com_parses_versions_and_complete_inventory() -> Result<(), PassportValidationError> {
    let raw = b"\x60\x15\x5F\x01\x040107\x5F\x36\x06040000\x5C\x03\x61\x75\x6F";
    assert_eq!(raw.len(), 23);
    match parse_fixture(raw, DataGroupId::Com)? {
        DataGroupValidationResult::Com(value) => {
            assert_eq!(value.version().to_string(), "1.7");
            assert_eq!(value.unicode_version().to_string(), "4.0.0");
            assert_eq!(value.data_group_tags_raw(), [0x61, 0x75, 0x6F]);
            assert_eq!(
                value.data_groups_present().collect::<Vec<_>>(),
                [DataGroupId::Dg1, DataGroupId::Dg2, DataGroupId::Dg15],
            );
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}

#[test]
fn synthetic_dg1_preserves_complete_mrz() -> Result<(), PassportValidationError> {
    let raw = synthetic_dg1()?;
    assert_eq!(raw.len(), 93);
    assert_eq!(&raw[..5], &[0x61, 0x5B, 0x5F, 0x1F, 0x58]);
    match parse_fixture(&raw, DataGroupId::Dg1)? {
        DataGroupValidationResult::Dg1(value) => {
            assert_eq!(value.mrz_length(), 88);
            assert_eq!(
                value
                    .expose_secret_elements()
                    .get("5F1F")
                    .map(|text| text.expose_secret()),
                Some(MRZ),
            );
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}

#[test]
fn synthetic_dg1_rejects_tampered_document_number_check_digit()
-> Result<(), PassportValidationError> {
    const DOCUMENT_NUMBER_CHECK_DIGIT_OFFSET: usize = 58;
    let mut raw = zeroize::Zeroizing::new(synthetic_dg1()?.to_vec());
    raw[DOCUMENT_NUMBER_CHECK_DIGIT_OFFSET] = b'7';
    assert!(matches!(
        parse_data_group(&raw),
        Err(DataGroupValidationError::InvalidContent(
            ValidationContext::Dg1Td3DocumentNumberCheckDigit
        )),
    ));
    Ok(())
}

#[test]
fn synthetic_dg2_parses_face_record_and_encoded_image() -> Result<(), PassportValidationError> {
    let raw = hex::decode(include_str!("../../../vectors/positive/dg2_valid_face.hex").trim())
        .map_err(|_| common::err_invalid_input_validation())?;
    assert_eq!(raw.len(), 448);
    match parse_fixture(&raw, DataGroupId::Dg2)? {
        DataGroupValidationResult::Dg2(value) => {
            assert_eq!(value.nr_images(), 1);
            assert_eq!(value.number_of_facial_images(), 1);
            assert_eq!(value.biometric_payload_length(), 410);
            assert_eq!(value.image_payload_length(), 364);
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}

#[test]
fn synthetic_dg15_parses_rsa_public_key() -> Result<(), PassportValidationError> {
    let raw = include_bytes!("../../../vectors/active_authentication/rsa_2048_dg15.der");
    assert_eq!(raw.len(), 298);
    match parse_fixture(raw, DataGroupId::Dg15)? {
        DataGroupValidationResult::Dg15(value) => {
            assert_eq!(value.public_key_container_length, 294);
            assert!(value.has_rsa_public_key);
            assert!(!value.has_ecdsa_public_key);
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}

#[test]
fn synthetic_sod_parses_signed_data_container() -> Result<(), PassportValidationError> {
    let contents = include_bytes!("../../../vectors/cms/sod_rsa_sha256.der");
    let raw = encode_lds_envelope(0x77, contents).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Sod,
            source,
        }
    })?;
    match parse_fixture(&raw, DataGroupId::Sod)? {
        DataGroupValidationResult::Sod(value) => {
            assert_eq!(value.signed_data_length, contents.len());
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}
