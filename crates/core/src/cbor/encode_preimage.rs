// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::MAX_CBOR_PAYLOAD_BYTES;
use crate::errors::{ErrorReason, PassportValidationError};
use crate::models::{ParsedClaimValue, PassportClaims};
use buffa::Enumeration;
use codec_cbor::{
    DeterministicCborError, DeterministicCborInteger, DeterministicCborMapEntry,
    DeterministicCborMapKey, DeterministicCborValue, encode_deterministic_cbor,
};
use rmrtd_proto::{FingerprintKey, FingerprintRecord};
use zeroize::Zeroizing;

pub(super) fn encode_fingerprint(
    mut record: FingerprintRecord,
) -> Result<Zeroizing<Vec<u8>>, PassportValidationError> {
    let fields = [
        (FingerprintKey::ChipId, std::mem::take(&mut record.chip_id)),
        (
            FingerprintKey::Dg1Hash,
            std::mem::take(&mut record.dg1_hash),
        ),
        (
            FingerprintKey::Dg2Hash,
            std::mem::take(&mut record.dg2_hash),
        ),
        (
            FingerprintKey::Dg11Hash,
            std::mem::take(&mut record.dg11_hash),
        ),
        (
            FingerprintKey::Dg12Hash,
            std::mem::take(&mut record.dg12_hash),
        ),
        (
            FingerprintKey::DocCompositeHash,
            std::mem::take(&mut record.doc_composite_hash),
        ),
    ];
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(fields.len().checked_add(1).ok_or(encode_failed())?)
        .map_err(|_| encode_failed())?;
    for (key, value) in fields {
        // Transfer the allocation into the codec's zeroizing value owner.
        let mut bytes = value.into_zeroizing();
        entries.push(fingerprint_entry(
            key,
            DeterministicCborValue::Bytes(std::mem::take(&mut *bytes)),
        )?);
    }
    entries.push(fingerprint_entry(
        FingerprintKey::SodSignatureValid,
        DeterministicCborValue::Bool(record.sod_signature_valid),
    )?);
    encode_preimage(entries)
}

fn fingerprint_entry(
    key: FingerprintKey,
    value: DeterministicCborValue,
) -> Result<DeterministicCborMapEntry, PassportValidationError> {
    // The v1 protobuf names define the frozen, lowercase CBOR text keys.
    let key = key.proto_name().strip_prefix("FINGERPRINT_KEY_").ok_or(
        PassportValidationError::CborEncode(ErrorReason::InvalidInput),
    )?;
    Ok(DeterministicCborMapEntry::new(
        DeterministicCborMapKey::text(key.to_ascii_lowercase()),
        value,
    ))
}

pub(crate) fn encode_claims_map(
    claims: &PassportClaims,
    omit_tag: Option<u16>,
) -> Result<Zeroizing<Vec<u8>>, PassportValidationError> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(claims.len())
        .map_err(|_| encode_failed())?;
    for (&tag, value) in claims {
        if Some(tag) != omit_tag {
            entries.push(DeterministicCborMapEntry::new(
                DeterministicCborMapKey::Integer(DeterministicCborInteger::unsigned(u64::from(
                    tag,
                ))),
                project_value(value)?,
            ));
        }
    }
    encode_preimage(entries)
}

fn project_value(
    value: &ParsedClaimValue,
) -> Result<DeterministicCborValue, PassportValidationError> {
    match value {
        ParsedClaimValue::Null => Ok(DeterministicCborValue::Null),
        ParsedClaimValue::Bool(value) => Ok(DeterministicCborValue::Bool(*value)),
        ParsedClaimValue::Int(value) => {
            let integer = if let Ok(value) = u64::try_from(*value) {
                DeterministicCborInteger::unsigned(value)
            } else {
                DeterministicCborInteger::negative(*value)
                    .map_err(|_| PassportValidationError::CborEncode(ErrorReason::InvalidInput))?
            };
            Ok(DeterministicCborValue::Integer(integer))
        }
        ParsedClaimValue::Text(value) => Ok(DeterministicCborValue::Text(value.clone())),
        ParsedClaimValue::Bytes(value) => Ok(DeterministicCborValue::Bytes(value.clone())),
    }
}

fn encode_preimage(
    entries: Vec<DeterministicCborMapEntry>,
) -> Result<Zeroizing<Vec<u8>>, PassportValidationError> {
    let bytes =
        encode_deterministic_cbor(&DeterministicCborValue::Map(entries)).map_err(|error| {
            let reason = match error {
                DeterministicCborError::OutputTooLarge
                | DeterministicCborError::LengthTooLarge
                | DeterministicCborError::AggregateTextBytesExceeded
                | DeterministicCborError::AggregateByteStringBytesExceeded => {
                    ErrorReason::SizeViolation
                }
                _ => ErrorReason::EncodeFailed,
            };
            PassportValidationError::CborEncode(reason)
        })?;
    // The local claims profile has a tighter bound than the general-purpose codec.
    if bytes.len() > MAX_CBOR_PAYLOAD_BYTES {
        return Err(PassportValidationError::CborDecode(
            ErrorReason::SizeViolation,
        ));
    }
    Ok(bytes)
}

fn encode_failed() -> PassportValidationError {
    PassportValidationError::CborEncode(ErrorReason::EncodeFailed)
}
