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
fn bsi2008_com_parses_with_expected_kind() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("EF_COM.bin")?;
    let raw = raw.as_slice();
    assert_eq!(raw.len(), 24);
    assert_eq!(&raw[0..2], &[0x60, 0x16]);
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Com,
            source,
        })?;
    assert_eq!(parsed.kind, DataGroupId::Com);
    match parsed.result {
        DataGroupValidationResult::Com(value) => {
            assert_eq!(value.version().to_string(), "1.7");
            assert_eq!(value.unicode_version().to_string(), "4.0.0");
            assert_eq!(value.data_group_tags_raw(), vec![0x61, 0x75, 0x63, 0x6E]);
            assert_eq!(
                value
                    .data_groups_present()
                    .map(|id| id.name())
                    .collect::<Vec<_>>(),
                vec![
                    "DG1".to_string(),
                    "DG2".to_string(),
                    "DG3".to_string(),
                    "DG14".to_string()
                ]
            );
            Ok(())
        }
        _ => Err(common::err_invalid_input_validation()),
    }
}
