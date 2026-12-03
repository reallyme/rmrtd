// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::parse_tlv_exact_local;
use rmrtd_types::passport::{ErrorReason, PassportValidationError};

const MAX_OID_CONTENT_BYTES: usize = 4096;
const MAX_OID_TEXT_BYTES: usize = 65_536;

pub fn encode_oid_der(oid: &str) -> Result<Vec<u8>, PassportValidationError> {
    let arcs = parse_oid_arcs(oid)?;
    if arcs.len() < 2 {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }

    let first = arcs[0];
    let second = arcs[1];
    if first > 2 {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }
    if first < 2 && second > 39 {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }

    let mut body = Vec::new();
    let head = first
        .checked_mul(40)
        .and_then(|value| value.checked_add(second))
        .ok_or(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InternalInvariantViolation,
        ))?;
    append_oid_base128_arc(head, &mut body)?;

    for arc in arcs.iter().skip(2) {
        append_oid_base128_arc(*arc, &mut body)?;
    }

    crate::encoding::encode_tlv(0x06, &body)
}

pub fn encode_oid_data_object_80(oid: &str) -> Result<Vec<u8>, PassportValidationError> {
    let mut oid_der = encode_oid_der(oid)?;
    oid_der[0] = 0x80;
    Ok(oid_der)
}

pub fn decode_oid_der(der: &[u8]) -> Result<String, PassportValidationError> {
    let tlv = parse_tlv_exact_local(der)?;
    if tlv.tag != 0x06 {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }
    decode_oid_value(tlv.value)
}

/// Decode bounded OID contents; this does not consume an outer ASN.1 envelope.
pub fn decode_oid_value(body: &[u8]) -> Result<String, PassportValidationError> {
    // Local representation policy bounds normalized OID strings and arc storage.
    if body.len() > MAX_OID_CONTENT_BYTES {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::SizeViolation,
        ));
    }
    // X.690 §§8.19.2–8.19.4 encode the first two arcs as one base-128 subidentifier.
    if body.is_empty() {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }

    let (head, consumed) = decode_oid_base128_arc(body)?;
    let (first, second) = if head < 40 {
        (0_u64, head)
    } else if head < 80 {
        (1_u64, head - 40)
    } else {
        (2_u64, head - 80)
    };

    let mut arcs = vec![first, second];
    let mut offset = consumed;
    while offset < body.len() {
        let (arc, arc_len) = decode_oid_base128_arc(&body[offset..])?;
        arcs.push(arc);
        offset = offset
            .checked_add(arc_len)
            .ok_or(PassportValidationError::InvalidAsn1Value(
                ErrorReason::ArithmeticOverflow,
            ))?;
    }

    let mut out = String::new();
    for (index, arc) in arcs.iter().enumerate() {
        if index > 0 {
            out.push('.');
        }
        out.push_str(&arc.to_string());
    }
    Ok(out)
}

fn parse_oid_arcs(oid: &str) -> Result<Vec<u64>, PassportValidationError> {
    if oid.len() > MAX_OID_TEXT_BYTES {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::SizeViolation,
        ));
    }
    if oid.trim().is_empty() {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }

    let mut out = Vec::new();
    for part in oid.split('.') {
        if part.is_empty() {
            return Err(PassportValidationError::InvalidAsn1Value(
                ErrorReason::InvalidInput,
            ));
        }
        let arc = part
            .parse::<u64>()
            .map_err(|_| PassportValidationError::InvalidAsn1Value(ErrorReason::ParseFailed))?;
        out.push(arc);
    }
    Ok(out)
}

fn append_oid_base128_arc(mut arc: u64, out: &mut Vec<u8>) -> Result<(), PassportValidationError> {
    let mut parts = [0_u8; 10];
    let mut index = parts
        .len()
        .checked_sub(1)
        .ok_or(PassportValidationError::InvalidAsn1Value(
            ErrorReason::ArithmeticOverflow,
        ))?;
    parts[index] = u8::try_from(arc & 0x7F).map_err(|_| {
        PassportValidationError::InvalidAsn1Value(ErrorReason::InternalInvariantViolation)
    })?;
    while arc > 0x7F {
        arc >>= 7;
        index = index
            .checked_sub(1)
            .ok_or(PassportValidationError::InvalidAsn1Value(
                ErrorReason::SizeViolation,
            ))?;
        let value = u8::try_from(arc & 0x7F).map_err(|_| {
            PassportValidationError::InvalidAsn1Value(ErrorReason::InternalInvariantViolation)
        })?;
        parts[index] = value | 0x80;
    }

    out.extend_from_slice(&parts[index..]);
    Ok(())
}

fn decode_oid_base128_arc(input: &[u8]) -> Result<(u64, usize), PassportValidationError> {
    if input.is_empty() {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }
    if input[0] == 0x80 {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }

    let mut value = 0_u64;
    let mut consumed = 0_usize;
    for byte in input {
        consumed = consumed
            .checked_add(1)
            .ok_or(PassportValidationError::InvalidAsn1Value(
                ErrorReason::ArithmeticOverflow,
            ))?;
        value = value
            .checked_mul(128)
            .and_then(|shifted| shifted.checked_add(u64::from(byte & 0x7F)))
            .ok_or(PassportValidationError::InvalidAsn1Value(
                ErrorReason::InternalInvariantViolation,
            ))?;

        if byte & 0x80 == 0 {
            return Ok((value, consumed));
        }
        if consumed >= 10 {
            return Err(PassportValidationError::InvalidAsn1Value(
                ErrorReason::SizeViolation,
            ));
        }
    }

    Err(PassportValidationError::InvalidAsn1Value(
        ErrorReason::DecodeFailed,
    ))
}
