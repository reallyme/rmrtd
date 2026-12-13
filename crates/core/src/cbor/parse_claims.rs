// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::safety::decode_bounded_claims;
use crate::errors::{ErrorReason, PassportValidationError};
use crate::models::{ParsedClaimValue, PassportClaims};
use codec_cbor::{DeterministicCborInteger, DeterministicCborMapKey, DeterministicCborValue};

pub fn parse_claims_cbor(bytes: &[u8]) -> Result<PassportClaims, PassportValidationError> {
    let decoded = decode_bounded_claims(bytes)?;
    let DeterministicCborValue::Map(entries) = &decoded else {
        return Err(PassportValidationError::CborDecode(
            ErrorReason::DecodeFailed,
        ));
    };

    let mut claims = PassportClaims::new();
    for entry in entries {
        let DeterministicCborMapKey::Integer(DeterministicCborInteger::Unsigned(tag)) = entry.key()
        else {
            return Err(PassportValidationError::CborDecode(
                ErrorReason::InvalidInput,
            ));
        };
        let tag = u16::try_from(*tag)
            .map_err(|_| PassportValidationError::CborDecode(ErrorReason::InvalidInput))?;
        // The shared decoder has already rejected duplicate canonical map keys.
        claims.insert(tag, parse_value(entry.value())?);
    }
    Ok(claims)
}

fn parse_value(
    value: &DeterministicCborValue,
) -> Result<ParsedClaimValue, PassportValidationError> {
    match value {
        DeterministicCborValue::Null => Ok(ParsedClaimValue::Null),
        DeterministicCborValue::Bool(value) => Ok(ParsedClaimValue::Bool(*value)),
        DeterministicCborValue::Integer(DeterministicCborInteger::Unsigned(value)) => {
            i64::try_from(*value)
                .map(ParsedClaimValue::Int)
                .map_err(|_| PassportValidationError::CborDecode(ErrorReason::InvalidInput))
        }
        DeterministicCborValue::Integer(DeterministicCborInteger::Negative(value)) => {
            Ok(ParsedClaimValue::Int(value.value()))
        }
        DeterministicCborValue::Text(value) => Ok(ParsedClaimValue::Text(value.clone())),
        DeterministicCborValue::Bytes(value) => Ok(ParsedClaimValue::Bytes(value.clone())),
        _ => Err(PassportValidationError::CborDecode(
            ErrorReason::UnsupportedOperation,
        )),
    }
}
