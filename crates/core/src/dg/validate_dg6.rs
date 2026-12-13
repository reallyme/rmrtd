// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DataGroupValidationError;
use crate::parsing::ber_tlv::parse_tlv_exact;
pub const DG6_TAG: u32 = 0x66;
/// Doc 9303 Part 10, 4.7.6 reserves DG6. No content interpretation is defined.
pub fn validate_dg6(input: &[u8]) -> Result<(), DataGroupValidationError> {
    let root = parse_tlv_exact(input)?;
    if root.tag != DG6_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG6_TAG,
            actual: root.tag,
        });
    }
    Err(DataGroupValidationError::UnsupportedDataGroup)
}
