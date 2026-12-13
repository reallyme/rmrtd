// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
use super::ber_tlv::decode_tag_prefix;
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};

fn reject(reason: BerTlvErrorReason) -> DataGroupValidationError {
    DataGroupValidationError::BerTlv(reason)
}

pub(super) fn validate_der_value(
    input: &[u8],
    value: &[u8],
) -> Result<(), DataGroupValidationError> {
    validate_der_length(input, value.len())?;
    let first = input[0]; // Called only after the entire TLV prefix was validated.
    let tag_number = first & 0x1F;
    if tag_number == 0x1F {
        // X.690 section 8.1.2.4 requires high-tag-number form only for numbers
        // at least 31, regardless of the identifier's tag class.
        if input.get(1).is_some_and(|byte| *byte < 0x1F) {
            return Err(reject(BerTlvErrorReason::NonMinimalTag));
        }
        return Ok(()); // Higher universal numbers require a schema-specific decoder.
    }
    if first & 0xC0 != 0 {
        return Ok(());
    }
    let constructed = first & 0x20 != 0;
    let container = matches!(tag_number, 8 | 11 | 16 | 17 | 29);
    if container && !constructed {
        return Err(reject(BerTlvErrorReason::PrimitiveContainer));
    }
    if !container && constructed {
        return Err(reject(BerTlvErrorReason::ConstructedPrimitive));
    }
    match tag_number {
        // X.690 8.2.1 and 11.1 fix BOOLEAN width and its two canonical values.
        1 if !matches!(value, [0x00] | [0xFF]) => Err(reject(BerTlvErrorReason::InvalidBoolean)),
        2 | 10 => validate_integer(value),
        3 => validate_bit_string(value),
        5 if !value.is_empty() => Err(reject(BerTlvErrorReason::InvalidNull)),
        6 | 13 => validate_object_identifier(value),
        _ => Ok(()),
    }
}

fn validate_der_length(input: &[u8], value_length: usize) -> Result<(), DataGroupValidationError> {
    let (_, identifier_length) = decode_tag_prefix(input)?;
    let first = input
        .get(identifier_length)
        .ok_or(reject(BerTlvErrorReason::MissingLength))?;
    if first & 0x80 == 0 {
        return Ok(());
    }
    let content_start = identifier_length
        .checked_add(1)
        .ok_or(reject(BerTlvErrorReason::ArithmeticOverflow))?;
    // X.690 10.1 requires the fewest octets, including short form below 128.
    // This check precedes tag-class/schema dispatch so nested context-specific
    // and high-numbered values cannot bypass the DER length rule.
    if value_length < 128 || input.get(content_start) == Some(&0) {
        return Err(reject(BerTlvErrorReason::NonMinimalLength));
    }
    Ok(())
}

fn validate_integer(value: &[u8]) -> Result<(), DataGroupValidationError> {
    // X.690 8.3.2 excludes redundant sign octets without discarding a required
    // sign-preserving prefix at the positive/negative boundary.
    if value.is_empty() {
        return Err(reject(BerTlvErrorReason::InvalidInteger));
    }
    if let [first, second, ..] = value
        && ((*first == 0 && second & 0x80 == 0) || (*first == 0xFF && second & 0x80 != 0))
    {
        return Err(reject(BerTlvErrorReason::InvalidInteger));
    }
    Ok(())
}

fn validate_bit_string(value: &[u8]) -> Result<(), DataGroupValidationError> {
    // X.690 11.2.1 requires unused tail bits to be zero; a bit count alone
    // is insufficient to establish canonical contents.
    let (&unused, bytes) = value
        .split_first()
        .ok_or(reject(BerTlvErrorReason::InvalidBitString))?;
    if unused > 7 || (bytes.is_empty() && unused != 0) {
        return Err(reject(BerTlvErrorReason::InvalidBitString));
    }
    if unused != 0 {
        let shift = u8::BITS
            .checked_sub(u32::from(unused))
            .ok_or(reject(BerTlvErrorReason::InvalidBitString))?;
        let mask = u8::MAX >> shift;
        if bytes.last().is_some_and(|last| last & mask != 0) {
            return Err(reject(BerTlvErrorReason::InvalidBitString));
        }
    }
    Ok(())
}

fn validate_object_identifier(value: &[u8]) -> Result<(), DataGroupValidationError> {
    // X.690 8.19.2 requires minimal, terminated base-128 subidentifiers.
    if value.is_empty() {
        return Err(reject(BerTlvErrorReason::InvalidObjectIdentifier));
    }
    let mut at_start = true;
    for byte in value {
        if at_start && *byte == 0x80 {
            return Err(reject(BerTlvErrorReason::InvalidObjectIdentifier));
        }
        at_start = byte & 0x80 == 0;
    }
    if !at_start {
        return Err(reject(BerTlvErrorReason::InvalidObjectIdentifier));
    }
    Ok(())
}
