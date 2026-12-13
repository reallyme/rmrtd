// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError, ValidationContext};
use crate::parsing::ber_tlv::parse_tlv_exact;

pub(super) fn validate_der_artifact(
    der: &[u8],
    context: ValidationContext,
) -> Result<(), PassportValidationError> {
    // Validate the complete supplied object before either provider is allowed to
    // parse a prefix. Fallback providers must not bypass this common boundary.
    let value =
        parse_tlv_exact(der).map_err(|_| PassportValidationError::X509ProcessingContext {
            context,
            reason: ErrorReason::StructuralViolation,
        })?;
    if value.tag != 0x30 {
        return Err(PassportValidationError::X509ProcessingContext {
            context,
            reason: ErrorReason::StructuralViolation,
        });
    }
    Ok(())
}
