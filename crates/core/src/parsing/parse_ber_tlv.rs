// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
use super::validate_tree::{TreeRules, validate_tree};
use crate::errors::{BerTlvErrorReason, DataGroupValidationError};

/// Local resource policy, independent of each data group's smaller profile limit.
pub const MAX_TLV_INPUT_LENGTH: usize = 16_777_216;
pub const MAX_TLV_CHILDREN: usize = 64;
pub const MAX_TLV_NESTING_DEPTH: usize = 32;
pub const MAX_TLV_NODES: usize = 4096;
// Preserve the whole wire identifier, including class/constructed bits, in u32.
const MAX_IDENTIFIER_OCTETS: usize = std::mem::size_of::<u32>();
const MAX_LENGTH_OCTETS: usize = 4;
const OCTET_RADIX: u16 = 256;

#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u32,
    pub value: &'a [u8],
}

impl std::fmt::Debug for Tlv<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tlv")
            .field("tag", &self.tag)
            .field("value_length", &self.value.len())
            .field("value", &"[REDACTED]")
            .finish()
    }
}

pub(super) fn checked_offset_add(
    left: usize,
    right: usize,
) -> Result<usize, DataGroupValidationError> {
    left.checked_add(right)
        .ok_or(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::ArithmeticOverflow,
        ))
}

pub(super) fn check_input_limit(input: &[u8]) -> Result<(), DataGroupValidationError> {
    if input.len() > MAX_TLV_INPUT_LENGTH {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::InputTooLarge,
        ));
    }
    Ok(())
}

pub fn parse_tlv_exact(input: &[u8]) -> Result<Tlv<'_>, DataGroupValidationError> {
    check_input_limit(input)?;
    let (tlv, consumed) = parse_tlv_prefix(input)?;
    if consumed != input.len() {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::TrailingData,
        ));
    }
    Ok(tlv)
}

pub fn decode_definite_length_prefix(
    input: &[u8],
) -> Result<(usize, usize), DataGroupValidationError> {
    parse_length(input)
}

/// Decode an ISO 7816 wire identifier without consuming a following length/value.
pub fn decode_tag_prefix(input: &[u8]) -> Result<(u32, usize), DataGroupValidationError> {
    let first = *input
        .first()
        .ok_or(DataGroupValidationError::EmptyPayload)?;
    // X.690 8.1.5 reserves this marker for indefinite-length termination;
    // this decoder's definite-only contract has no such terminator.
    if first == 0 {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::EndOfContents,
        ));
    }
    if first & 0x1F != 0x1F {
        return Ok((u32::from(first), 1));
    }
    let mut tag = u32::from(first);
    let mut index = 1_usize;
    while index < input.len() {
        if index >= MAX_IDENTIFIER_OCTETS {
            return Err(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::TagTooLong,
            ));
        }
        let byte = input[index];
        if index == 1 && byte & 0x7F == 0 {
            return Err(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::NonMinimalTag,
            ));
        }
        tag = tag
            .checked_mul(u32::from(OCTET_RADIX))
            .and_then(|prefix| prefix.checked_add(u32::from(byte)))
            .ok_or(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::TagTooLong,
            ))?;
        index = checked_offset_add(index, 1)?;
        if byte & 0x80 == 0 {
            return Ok((tag, index));
        }
    }
    Err(DataGroupValidationError::BerTlv(
        BerTlvErrorReason::TruncatedTag,
    ))
}

/// Parse siblings with bounded allocation; duplicate meaning belongs to the schema.
pub fn parse_tlv_children(input: &[u8]) -> Result<Vec<Tlv<'_>>, DataGroupValidationError> {
    check_input_limit(input)?;
    let mut offset = 0_usize;
    let mut output = Vec::new();
    while offset < input.len() {
        if output.len() >= MAX_TLV_CHILDREN {
            return Err(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::TooManyChildren,
            ));
        }
        let (tlv, consumed) = parse_tlv_prefix(&input[offset..])?;
        offset = checked_offset_add(offset, consumed)?;
        output
            .try_reserve(1)
            .map_err(|_| DataGroupValidationError::BerTlv(BerTlvErrorReason::AllocationFailed))?;
        output.push(tlv);
    }
    Ok(output)
}

pub fn validate_nested_tlv_der_like(
    input: &[u8],
    max_depth: usize,
) -> Result<(), DataGroupValidationError> {
    validate_tree(input, max_depth, TreeRules::Lds { opaque_tags: &[] })
}

pub fn validate_nested_tlv_der_like_with_opaque_tags(
    input: &[u8],
    max_depth: usize,
    opaque_tags: &[u32],
) -> Result<(), DataGroupValidationError> {
    validate_tree(input, max_depth, TreeRules::Lds { opaque_tags })
}

/// Validate DER framing, type form and common primitive canonicality. This does not
/// infer an ASN.1 schema, SET versus SET OF ordering, or certificate/time policy.
pub fn validate_nested_tlv_der_strict(
    input: &[u8],
    max_depth: usize,
) -> Result<(), DataGroupValidationError> {
    validate_tree(input, max_depth, TreeRules::Der)
}

/// Schema-specific breadth policy, retaining the shared framing and node checks.
pub(crate) fn validate_der_with_child_limit(
    input: &[u8],
    max_depth: usize,
    max_children: usize,
) -> Result<(), DataGroupValidationError> {
    super::validate_tree::validate_tree_with_child_limit(
        input,
        max_depth,
        TreeRules::Der,
        max_children,
    )
}

pub(crate) fn parse_tlv_prefix(input: &[u8]) -> Result<(Tlv<'_>, usize), DataGroupValidationError> {
    let (tag, tag_length) = decode_tag_prefix(input)?;
    let (value_length, length_length) = parse_length(&input[tag_length..])?;
    let header_length = checked_offset_add(tag_length, length_length)?;
    let end = checked_offset_add(header_length, value_length)?;
    let value = input
        .get(header_length..end)
        .ok_or(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::TruncatedValue,
        ))?;
    Ok((Tlv { tag, value }, end))
}

fn parse_length(input: &[u8]) -> Result<(usize, usize), DataGroupValidationError> {
    let first = *input.first().ok_or(DataGroupValidationError::BerTlv(
        BerTlvErrorReason::MissingLength,
    ))?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }
    let octets = usize::from(first & 0x7F);
    if octets == 0 {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::IndefiniteLength,
        ));
    }
    if octets > MAX_LENGTH_OCTETS {
        return Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::LengthTooLong,
        ));
    }
    let end = checked_offset_add(1, octets)?;
    let encoded = input.get(1..end).ok_or(DataGroupValidationError::BerTlv(
        BerTlvErrorReason::TruncatedLength,
    ))?;
    // X.690 8.1.3.5 permits redundant long-form octets in BER. ICAO
    // 9303-10 3.6.6 recommends short encodings rather than requiring DER.
    // Strict DER validates the minimum-size rule separately at every node.
    let mut length = 0_usize;
    for byte in encoded {
        length = length
            .checked_mul(usize::from(OCTET_RADIX))
            .and_then(|prefix| prefix.checked_add(usize::from(*byte)))
            .ok_or(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::ArithmeticOverflow,
            ))?;
    }
    Ok((length, end))
}

#[cfg(test)]
#[path = "tests/test_ber_tlv.rs"]
mod tests;
