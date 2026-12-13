// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::cbor::{claim_key, encode_claims_map};
use crate::errors::{ErrorReason, PassportValidationError};
use crate::models::{ParsedClaimValue, PassportClaims};
use rmrtd_crypto::primitives::{Sha2_256Digest, sha256};
use rmrtd_proto::ClaimTag;

pub(super) fn require_claim_bytes_len32(
    claims: &PassportClaims,
    tag: u16,
    field: crate::errors::ValidationContext,
) -> Result<&[u8], PassportValidationError> {
    let Some(ParsedClaimValue::Bytes(value)) = claims.get(&tag) else {
        return Err(PassportValidationError::InvalidField {
            field,
            reason: ErrorReason::MissingData,
        });
    };
    if value.len() != 32 {
        return Err(PassportValidationError::InvalidHashLength {
            field,
            actual: value.len(),
        });
    }
    Ok(value)
}

pub fn validate_mrz_check_digit(value: &str, expected_digit: u8) -> bool {
    let mut sum = 0_u32;
    let multipliers = [7_u32, 3_u32, 1_u32];

    for (idx, ch) in value.chars().enumerate() {
        let n = match ch {
            '0'..='9' => u32::from(ch) - u32::from('0'),
            'A'..='Z' => (u32::from(ch) - u32::from('A')) + 10,
            '<' | ' ' => 0,
            _ => return false,
        };
        // Reducing each step bounds the accumulator even for long caller inputs.
        sum = (sum + n * multipliers[idx % 3]) % 10;
    }

    u8::try_from(sum).is_ok_and(|digit| digit == expected_digit)
}

pub(super) fn claims_digest_without_tag_108(
    claims: &PassportClaims,
) -> Result<Sha2_256Digest, PassportValidationError> {
    let encoded = encode_claims_map(claims, Some(claim_key(ClaimTag::ClaimsDigest)?))?;

    Ok(sha256(&encoded))
}

pub(super) fn is_supported_aa_signature_alg(alg: &str) -> bool {
    matches!(
        alg,
        "ES256"
            | "ES384"
            | "ES512"
            | "RS256"
            | "RS384"
            | "RS512"
            | "RS_ISO9796_2_SHA1"
            | "RS_ISO9796_2_SHA224"
            | "RS_ISO9796_2_SHA256"
            | "RS_ISO9796_2_SHA384"
            | "RS_ISO9796_2_SHA512"
    )
}
