// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::protocol_primitives::encode_asn1_length;
use rmrtd_types::passport::{ErrorReason, PassportValidationError};

const MAX_ENCODED_TLV_LENGTH: usize = 16_777_216;

/// Encode an ISO 7816 wire identifier, including every class and continuation octet.
pub fn encode_wire_tag(tag: u32) -> Result<Vec<u8>, PassportValidationError> {
    let raw = tag.to_be_bytes();
    let start = raw.iter().position(|byte| *byte != 0).ok_or_else(invalid)?;
    let bytes = &raw[start..];
    // X.690 §8.1.5 reserves tag zero for indefinite-length termination.
    // The ISO 7816 LDS profile also permits the two-octet tags in Doc 9303
    // Part 10 Table 35, so this is wire-tag validation rather than DER tag numbering.
    if bytes[0] & 31 != 31 {
        if bytes.len() != 1 {
            return Err(invalid());
        }
    } else {
        let remaining = bytes.get(1..).ok_or_else(invalid)?;
        let (last, continuation) = remaining.split_last().ok_or_else(invalid)?;
        if remaining[0] & 127 == 0
            || last & 128 != 0
            || continuation.iter().any(|byte| byte & 128 == 0)
        {
            return Err(invalid());
        }
    }
    Ok(bytes.to_vec())
}

/// Assemble one bounded definite-length TLV without truncating an identifier.
pub fn encode_tlv(tag: u32, value: &[u8]) -> Result<Vec<u8>, PassportValidationError> {
    let identifier = encode_wire_tag(tag)?;
    let length = encode_asn1_length(value.len())?;
    let capacity = identifier
        .len()
        .checked_add(length.len())
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(PassportValidationError::Asn1Length(
            ErrorReason::ArithmeticOverflow,
        ))?;
    if capacity > MAX_ENCODED_TLV_LENGTH {
        return Err(PassportValidationError::Asn1Length(
            ErrorReason::SizeViolation,
        ));
    }
    let mut output = Vec::with_capacity(capacity);
    output.extend_from_slice(&identifier);
    output.extend_from_slice(&length);
    output.extend_from_slice(value);
    Ok(output)
}

fn invalid() -> PassportValidationError {
    PassportValidationError::InvalidAsn1Value(ErrorReason::InvalidInput)
}
