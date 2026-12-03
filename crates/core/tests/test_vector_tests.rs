// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::dg1;
use rmrtd_core::dg::dg2;
use rmrtd_core::{DataGroupValidationError, PassportValidationError};
use std::fs;
use std::path::PathBuf;

fn vectors_root() -> Result<PathBuf, PassportValidationError> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors");
    if !root.exists() {
        return Err(PassportValidationError::InvalidField {
            field: rmrtd_core::errors::ValidationContext::TestVectorsRoot,
            reason: rmrtd_core::errors::ErrorReason::InvalidInput,
        });
    }
    Ok(root)
}

fn load_hex_vector(relative: &str) -> Result<Vec<u8>, PassportValidationError> {
    let path = vectors_root()?.join(relative);
    let raw = fs::read_to_string(&path).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorRead,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })?;
    let compact: String = raw.chars().filter(|ch| !ch.is_whitespace()).collect();
    hex::decode(&compact).map_err(|_| PassportValidationError::InvalidField {
        field: rmrtd_core::errors::ValidationContext::TestVectorHexDecode,
        reason: rmrtd_core::errors::ErrorReason::InvalidInput,
    })
}

#[test]
fn vector_positive_dg1_validates() -> Result<(), PassportValidationError> {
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

    let mut bytes = vec![0x61_u8, 0x5B, 0x5F, 0x1F, 0x58];
    bytes.extend_from_slice(&mrz);
    let report = dg1::validate_dg1(&bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: rmrtd_core::DataGroupId::Dg1,
            source,
        }
    })?;
    assert_eq!(report.mrz_length(), 88);
    Ok(())
}

#[test]
fn vector_negative_dg1_wrong_tag_fails_with_typed_error() -> Result<(), PassportValidationError> {
    let bytes = load_hex_vector("negative/dg1_wrong_tag.hex")?;
    let result = dg1::validate_dg1(&bytes);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::UnexpectedTag {
            expected: 0x61,
            actual: 0x62
        })
    ));
    Ok(())
}

#[test]
fn vector_positive_dg2_validates() -> Result<(), PassportValidationError> {
    let bytes = load_hex_vector("positive/dg2_valid_face.hex")?;
    let result = dg2::validate_dg2(&bytes);
    assert!(result.is_ok());
    Ok(())
}

#[test]
fn vector_negative_dg2_missing_image_header_fails() -> Result<(), PassportValidationError> {
    let bytes = load_hex_vector("negative/dg2_missing_image_header.hex")?;
    let result = dg2::validate_dg2(&bytes);
    assert_eq!(
        result.err(),
        Some(DataGroupValidationError::Face(
            rmrtd_core::errors::FaceErrorReason::ImageEncoding
        ))
    );
    Ok(())
}
