// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Permanent specification regressions independent of reference observations.
use rmrtd_core::dg::mrz_info::{MrzDocumentType, parse_mrz};
use rmrtd_core::errors::{DataGroupValidationError, ErrorReason};

fn decode_fixture(encoded: &str) -> Result<Vec<u8>, DataGroupValidationError> {
    hex::decode(encoded.trim())
        .map_err(|_| DataGroupValidationError::BerTlvBoundary(ErrorReason::InvalidInput))
}

#[test]
fn td2_composite_includes_document_number_fillers() -> Result<(), DataGroupValidationError> {
    let bytes = decode_fixture(include_str!(
        "../../../vectors/positive/mrz_td2_short_number.hex"
    ))?;
    let parsed = parse_mrz(&bytes)?;
    assert_eq!(parsed.document_type(), MrzDocumentType::Td2);
    Ok(())
}

#[test]
fn td2_rejects_checksum_computed_after_removing_document_fillers()
-> Result<(), DataGroupValidationError> {
    let bytes = decode_fixture(include_str!(
        "../../../vectors/negative/mrz_td2_short_number_legacy_composite.hex"
    ))?;
    assert_eq!(
        parse_mrz(&bytes).err(),
        Some(DataGroupValidationError::InvalidContent(
            rmrtd_core::errors::ValidationContext::Dg1Td2CompositeCheckDigit
        ))
    );
    Ok(())
}
