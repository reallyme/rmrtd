// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "common/read_bsi_fixture.rs"]
mod bsi_fixture;
use rmrtd_core::errors::{ErrorReason, PassportValidationError};
use rmrtd_core::{DataGroupId, DataGroupValidationResult, parse_data_group};

#[test]
#[ignore = "requires a locally supplied BSI specimen corpus"]
fn bsi2008_dg3_retains_both_restricted_fingerprint_records() -> Result<(), PassportValidationError>
{
    let raw = bsi_fixture::read("Datagroup3.bin")?;
    let raw = raw.as_slice();
    let parsed =
        parse_data_group(raw).map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg3,
            source,
        })?;
    let DataGroupValidationResult::Dg3(value) = parsed.result else {
        return Err(PassportValidationError::Validation(
            ErrorReason::StructuralViolation,
        ));
    };
    assert!(value.raw() == raw);
    let view = value
        .view()
        .map_err(|source| PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg3,
            source,
        })?;
    assert_eq!(view.records().len(), 2);
    for record in view.records() {
        assert_eq!(record.images().len(), 1);
        assert_eq!(record.header().depth(), 8);
    }
    Ok(())
}
