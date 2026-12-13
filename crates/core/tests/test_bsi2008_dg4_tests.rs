// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::{
    DataGroupId, DataGroupValidationResult, PassportValidationError, parse_data_group,
};
#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg4_preserves_two_individually_encoded_eyes() -> Result<(), PassportValidationError> {
    let raw = bsi_fixture::read("Datagroup4.bin")?;
    let raw = raw.as_slice();
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg4,
            source,
        })?;
    assert!(matches!(parsed.result, DataGroupValidationResult::Dg4(_)));
    if let DataGroupValidationResult::Dg4(value) = parsed.result {
        let map_iris = |reason: rmrtd_core::errors::IrisErrorReason| {
            PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg4,
                source: reason.into(),
            }
        };
        let view = value
            .view()
            .map_err(|source| PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg4,
                source,
            })?;
        assert!(view.raw() == raw);
        assert_eq!(view.records().len(), 2);
        assert_eq!(
            view.records()[0].eyes()[0].eye().map_err(map_iris)?,
            rmrtd_core::dg::biometric::Side::Right
        );
        assert_eq!(
            view.records()[1].eyes()[0].eye().map_err(map_iris)?,
            rmrtd_core::dg::biometric::Side::Left
        );
    }
    Ok(())
}
