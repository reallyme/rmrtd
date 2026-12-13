// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
#[path = "common/mod.rs"]
mod common;

use rmrtd_core::{
    DataGroupId, DataGroupValidationResult, PassportValidationError, parse_data_group,
};

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg2_parses_with_expected_kind() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("Datagroup2.bin")?;
    let raw = raw.as_slice();
    assert_eq!(raw.len(), 15_083);
    assert_eq!(&raw[0..4], &[0x75, 0x82, 0x3A, 0xE7]);
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg2,
            source,
        })?;
    assert_eq!(parsed.kind, DataGroupId::Dg2);
    match parsed.result {
        DataGroupValidationResult::Dg2(value) => {
            assert_eq!(value.biometric_payload_length(), 15_045);
            assert_eq!(value.nr_images(), 1);
            assert_eq!(value.number_of_facial_images(), 1);
            assert!(value.length_of_record() > 0);
            assert!(value.image_width() > 0);
            assert!(value.image_height() > 0);
            assert!(value.image_payload_length() >= 1_024);
            assert!(!value.image_data().is_empty());
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}
