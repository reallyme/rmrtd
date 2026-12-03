// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
#[path = "common/mod.rs"]
mod common;

use rmrtd_core::{
    DataGroupId, DataGroupValidationError, DataGroupValidationResult, PassportValidationError,
    parse_data_group,
};
use secrecy::ExposeSecret;

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg1_parses_with_expected_kind() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("Datagroup1.bin")?;
    let raw = raw.as_slice();
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg1,
            source,
        })?;
    assert_eq!(parsed.kind, DataGroupId::Dg1);
    match parsed.result {
        DataGroupValidationResult::Dg1(value) => {
            assert_eq!(value.mrz_length(), 88);
            let mrz = value.expose_secret_elements().get("5F1F");
            assert!(mrz.map(|text| text.expose_secret().as_bytes()) == raw.get(5..93));
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg1_rejects_tampered_document_number_check_digit() -> Result<(), PassportValidationError>
{
    let mut fixture = bsi_fixture::read("Datagroup1.bin")?;
    let raw = fixture.as_mut_slice();
    let mrz_offset = 5_usize;
    let td3_document_number_check_digit_offset = mrz_offset + 53;
    raw[td3_document_number_check_digit_offset] =
        if raw[td3_document_number_check_digit_offset] == b'9' {
            b'0'
        } else {
            raw[td3_document_number_check_digit_offset] + 1
        };

    let result = parse_data_group(raw);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::Dg1Td3DocumentNumberCheckDigit
        ))
    ));
    Ok(())
}
