// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{MAX_CBOR_ELEMENTS_PER_CONTAINER, MAX_CBOR_NESTING_DEPTH, MAX_CBOR_PAYLOAD_BYTES};
use crate::errors::{ErrorReason, PassportValidationError};
use codec_cbor::{DeterministicCborError, DeterministicCborValue, decode_deterministic_cbor};

pub(super) fn decode_bounded_claims(
    bytes: &[u8],
) -> Result<DeterministicCborValue, PassportValidationError> {
    if bytes.len() > MAX_CBOR_PAYLOAD_BYTES {
        return Err(PassportValidationError::CborDecode(
            ErrorReason::SizeViolation,
        ));
    }
    // The shared codec enforces RFC 8949 §4.2.3 deterministic encoding before
    // the claims schema interprets tags. Its temporary value owner erases PII.
    let value = decode_deterministic_cbor(bytes).map_err(map_error)?;
    validate_limits(&value, 0)?;
    Ok(value)
}

fn validate_limits(
    value: &DeterministicCborValue,
    depth: usize,
) -> Result<(), PassportValidationError> {
    if depth > MAX_CBOR_NESTING_DEPTH {
        return Err(structure());
    }
    let child_depth = depth.checked_add(1).ok_or_else(structure)?;
    // The passport profile retains stricter local limits than the generic codec.
    match value {
        DeterministicCborValue::Array(values) => {
            if values.len() > MAX_CBOR_ELEMENTS_PER_CONTAINER {
                return Err(structure());
            }
            for child in values {
                validate_limits(child, child_depth)?;
            }
        }
        DeterministicCborValue::Map(entries) => {
            if entries.len() > MAX_CBOR_ELEMENTS_PER_CONTAINER {
                return Err(structure());
            }
            for entry in entries {
                validate_limits(entry.value(), child_depth)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn structure() -> PassportValidationError {
    PassportValidationError::CborDecode(ErrorReason::StructuralViolation)
}

fn map_error(error: DeterministicCborError) -> PassportValidationError {
    let reason = match error {
        DeterministicCborError::InputTooLarge
        | DeterministicCborError::LengthTooLarge
        | DeterministicCborError::AggregateTextBytesExceeded
        | DeterministicCborError::AggregateByteStringBytesExceeded => ErrorReason::SizeViolation,
        DeterministicCborError::DepthExceeded
        | DeterministicCborError::NodeLimitExceeded
        | DeterministicCborError::ContainerEntriesExceeded
        | DeterministicCborError::DuplicateMapKey => ErrorReason::StructuralViolation,
        DeterministicCborError::NonCanonicalInteger
        | DeterministicCborError::MapKeysOutOfOrder
        | DeterministicCborError::TrailingBytes => ErrorReason::InvalidInput,
        _ => ErrorReason::DecodeFailed,
    };
    PassportValidationError::CborDecode(reason)
}
