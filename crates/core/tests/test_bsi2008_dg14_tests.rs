// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::{
    DataGroupId, DataGroupValidationResult, PassportValidationError, parse_data_group,
};

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg14_parses_with_expected_kind() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("Datagroup14.bin")?;
    let raw = raw.as_slice();
    assert_eq!(raw.len(), 334);
    assert_eq!(&raw[0..4], &[0x6E, 0x82, 0x01, 0x4A]);
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg14,
            source,
        })?;
    assert_eq!(parsed.kind, DataGroupId::Dg14);
    match parsed.result {
        DataGroupValidationResult::Dg14(value) => {
            assert_eq!(value.payload_length(), 330);
            assert!(value.security_info_count() > 0);
            Ok(())
        }
        _ => Err(PassportValidationError::Validation(
            rmrtd_core::errors::ErrorReason::InvalidInput,
        )),
    }
}
