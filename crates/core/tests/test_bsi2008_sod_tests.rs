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
fn bsi2008_sod_parses_with_expected_kind() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("EF_SOD.bin")?;
    let raw = raw.as_slice();
    assert_eq!(raw.len(), 1_076);
    assert_eq!(&raw[0..4], &[0x77, 0x82, 0x04, 0x30]);
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Sod,
            source,
        })?;
    assert_eq!(parsed.kind, DataGroupId::Sod);
    match parsed.result {
        DataGroupValidationResult::Sod(value) => {
            assert_eq!(value.signed_data_length, 1_072);
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}
