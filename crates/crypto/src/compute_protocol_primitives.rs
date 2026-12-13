// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "protocol_primitives/parse_oid.rs"]
mod oid;
pub use oid::{decode_oid_der, decode_oid_value, encode_oid_data_object_80, encode_oid_der};
use rmrtd_types::SensitiveBytes;
#[path = "protocol_primitives/encrypt_blocks.rs"]
pub(crate) mod block_modes;
use block_modes::{cbc_decrypt_nopad, cbc_encrypt_nopad, ecb_encrypt_nopad, normalize_3des_key};
use rmrtd_types::passport::{ErrorReason, PassportValidationError};

use aes::{Aes128, Aes192, Aes256};
use des::{Des, TdesEde3};
use zeroize::Zeroizing;

const AES_BLOCK_SIZE: usize = 16;
const DES_BLOCK_SIZE: usize = 8;

pub fn aes_cbc_encrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    match key.len() {
        16 => cbc_encrypt_nopad::<Aes128>(key, message, iv, AES_BLOCK_SIZE),
        24 => cbc_encrypt_nopad::<Aes192>(key, message, iv, AES_BLOCK_SIZE),
        32 => cbc_encrypt_nopad::<Aes256>(key, message, iv, AES_BLOCK_SIZE),
        _ => Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        )),
    }
}

pub fn aes_cbc_decrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    match key.len() {
        16 => cbc_decrypt_nopad::<Aes128>(key, message, iv, AES_BLOCK_SIZE),
        24 => cbc_decrypt_nopad::<Aes192>(key, message, iv, AES_BLOCK_SIZE),
        32 => cbc_decrypt_nopad::<Aes256>(key, message, iv, AES_BLOCK_SIZE),
        _ => Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        )),
    }
}

pub fn aes_ecb_encrypt_nopad(
    key: &[u8],
    message: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    match key.len() {
        16 => ecb_encrypt_nopad::<Aes128>(key, message, AES_BLOCK_SIZE),
        24 => ecb_encrypt_nopad::<Aes192>(key, message, AES_BLOCK_SIZE),
        32 => ecb_encrypt_nopad::<Aes256>(key, message, AES_BLOCK_SIZE),
        _ => Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        )),
    }
}

pub fn triple_des_cbc_encrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    let fixed_key = normalize_3des_key(key)?;
    cbc_encrypt_nopad::<TdesEde3>(&fixed_key, message, iv, DES_BLOCK_SIZE)
}

pub fn triple_des_cbc_decrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    let fixed_key = normalize_3des_key(key)?;
    cbc_decrypt_nopad::<TdesEde3>(&fixed_key, message, iv, DES_BLOCK_SIZE)
}

pub fn des_cbc_encrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    cbc_encrypt_nopad::<Des>(key, message, iv, DES_BLOCK_SIZE)
}

pub fn des_cbc_decrypt_nopad(
    key: &[u8],
    message: &[u8],
    iv: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    cbc_decrypt_nopad::<Des>(key, message, iv, DES_BLOCK_SIZE)
}

pub fn des_ecb_encrypt_nopad(
    key: &[u8],
    message: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    ecb_encrypt_nopad::<Des>(key, message, DES_BLOCK_SIZE)
}

pub fn xor_bytes(lhs: &[u8], rhs: &[u8]) -> Result<SensitiveBytes, PassportValidationError> {
    if lhs.len() != rhs.len() {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }
    let mut out = crate::primitives::octets::buffer(lhs.len())
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::SizeViolation))?;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        out.push(*a ^ *b);
    }
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}

pub fn pad_iso9797_method2(
    bytes: &[u8],
    block_size: usize,
) -> Result<SensitiveBytes, PassportValidationError> {
    let block = match block_size {
        8 => crate::primitives::PaddingBlock::Des8,
        16 => crate::primitives::PaddingBlock::Aes16,
        _ => return Err(PassportValidationError::Padding(ErrorReason::InvalidInput)),
    };
    crate::primitives::pad_method2(bytes, block)
        .map_err(|_| PassportValidationError::Padding(ErrorReason::SizeViolation))
}

pub fn unpad_iso9797_method2(bytes: &[u8]) -> Result<SensitiveBytes, PassportValidationError> {
    let raw = crate::primitives::unpad_method2(bytes, crate::primitives::PaddingBlock::Des8)
        .map_err(|_| PassportValidationError::Padding(ErrorReason::IntegrityVerificationFailed))?;
    crate::primitives::octets::copy(raw)
        .map_err(|_| PassportValidationError::Padding(ErrorReason::SizeViolation))
}

pub fn decode_asn1_length(bytes: &[u8]) -> Result<(usize, usize), PassportValidationError> {
    decode_definite_length_prefix_local(bytes)
}

pub fn encode_asn1_length(length: usize) -> Result<Vec<u8>, PassportValidationError> {
    if length < 0x80 {
        let value = u8::try_from(length).map_err(|_| {
            PassportValidationError::Asn1Length(ErrorReason::InternalInvariantViolation)
        })?;
        return Ok(vec![value]);
    }
    if length <= 0xFF {
        let value = u8::try_from(length).map_err(|_| {
            PassportValidationError::Asn1Length(ErrorReason::InternalInvariantViolation)
        })?;
        return Ok(vec![0x81, value]);
    }
    if length <= 0xFFFF {
        let hi = u8::try_from((length >> 8) & 0xFF).map_err(|_| {
            PassportValidationError::Asn1Length(ErrorReason::InternalInvariantViolation)
        })?;
        let lo = u8::try_from(length & 0xFF).map_err(|_| {
            PassportValidationError::Asn1Length(ErrorReason::InternalInvariantViolation)
        })?;
        return Ok(vec![0x82, hi, lo]);
    }
    Err(PassportValidationError::Asn1Length(
        ErrorReason::SizeViolation,
    ))
}

pub fn int_to_bytes(value: usize, remove_padding: bool) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let be = value.to_be_bytes();
    if !remove_padding {
        return be.to_vec();
    }
    let mut first_non_zero = 0usize;
    while first_non_zero < be.len() && be[first_non_zero] == 0 {
        first_non_zero = match first_non_zero.checked_add(1) {
            Some(value) => value,
            None => return Vec::new(),
        };
    }
    be[first_non_zero..].to_vec()
}

pub fn wrap_data_object(tag: u8, value: &[u8]) -> Result<SensitiveBytes, PassportValidationError> {
    let length = encode_asn1_length(value.len())?;
    let capacity = value
        .len()
        .checked_add(length.len())
        .and_then(|n| n.checked_add(1))
        .ok_or(PassportValidationError::Asn1Length(
            ErrorReason::ArithmeticOverflow,
        ))?;
    let mut out = crate::primitives::octets::buffer(capacity)
        .map_err(|_| PassportValidationError::Asn1Length(ErrorReason::SizeViolation))?;
    out.push(tag);
    out.extend_from_slice(&length);
    out.extend_from_slice(value);
    Ok(SensitiveBytes::from_vec(std::mem::take(&mut *out)))
}

pub fn unwrap_data_object(
    expected_tag: u8,
    wrapped: &[u8],
) -> Result<SensitiveBytes, PassportValidationError> {
    let tlv = parse_tlv_exact_local(wrapped)?;

    if tlv.tag != u32::from(expected_tag) {
        return Err(PassportValidationError::InvalidDataPassed(
            ErrorReason::InvalidInput,
        ));
    }

    crate::primitives::octets::copy(tlv.value)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::SizeViolation))
}

pub fn calc_hash(bytes: &[u8], algorithm: &str) -> Result<SensitiveBytes, PassportValidationError> {
    use crate::primitives::DigestAlgorithm;
    let algorithm = match algorithm {
        value if value.eq_ignore_ascii_case("sha1") => DigestAlgorithm::Sha1,
        value if value.eq_ignore_ascii_case("sha224") => DigestAlgorithm::Sha224,
        value if value.eq_ignore_ascii_case("sha256") => DigestAlgorithm::Sha256,
        value if value.eq_ignore_ascii_case("sha384") => DigestAlgorithm::Sha384,
        value if value.eq_ignore_ascii_case("sha512") => DigestAlgorithm::Sha512,
        _ => {
            return Err(PassportValidationError::InvalidHashAlgorithmSpecified(
                ErrorReason::UnsupportedOperation,
            ));
        }
    };
    crate::primitives::digest_parts(algorithm, &[bytes])
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::SizeViolation))
}

pub fn generate_secure_random_bytes(
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, PassportValidationError> {
    if length == 0 || length > crate::random::MAX_RANDOM_OUTPUT_BYTES {
        return Err(PassportValidationError::ProtocolPrimitive(
            ErrorReason::InvalidInput,
        ));
    }
    let mut bytes = crate::primitives::octets::buffer(length)
        .map_err(|_| PassportValidationError::ProtocolPrimitive(ErrorReason::SizeViolation))?;
    bytes.resize(length, 0);
    crate::random::fill_random(bytes.as_mut_slice(), crate::random::RngOutputKind::Generic)?;
    Ok(bytes)
}

struct LocalTlv<'a> {
    tag: u32,
    value: &'a [u8],
}

fn parse_tlv_exact_local(input: &[u8]) -> Result<LocalTlv<'_>, PassportValidationError> {
    if input.is_empty() {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::InvalidInput,
        ));
    }
    let tag = u32::from(input[0]);
    let (value_len, len_len) = decode_definite_length_prefix_local(&input[1..])?;
    let header_len = len_len
        .checked_add(1)
        .ok_or(PassportValidationError::InvalidAsn1Value(
            ErrorReason::ArithmeticOverflow,
        ))?;
    let total_len =
        header_len
            .checked_add(value_len)
            .ok_or(PassportValidationError::InvalidAsn1Value(
                ErrorReason::ArithmeticOverflow,
            ))?;
    if input.len() != total_len {
        return Err(PassportValidationError::InvalidAsn1Value(
            ErrorReason::ParseFailed,
        ));
    }
    Ok(LocalTlv {
        tag,
        value: &input[header_len..],
    })
}

fn decode_definite_length_prefix_local(
    input: &[u8],
) -> Result<(usize, usize), PassportValidationError> {
    if input.is_empty() {
        return Err(PassportValidationError::Asn1Length(
            ErrorReason::DecodeFailed,
        ));
    }
    let first = input[0];
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }

    let octets = usize::from(first & 0x7F);
    let header_len = octets
        .checked_add(1)
        .ok_or(PassportValidationError::Asn1Length(
            ErrorReason::ArithmeticOverflow,
        ))?;
    if octets == 0 || octets > 4 || input.len() < header_len {
        return Err(PassportValidationError::Asn1Length(
            ErrorReason::DecodeFailed,
        ));
    }

    let mut value_len = 0_usize;
    for (i, b) in input[1..=octets].iter().enumerate() {
        if i == 0 && *b == 0 {
            return Err(PassportValidationError::Asn1Length(
                ErrorReason::DecodeFailed,
            ));
        }
        value_len = value_len
            .checked_mul(256)
            .and_then(|v| v.checked_add(usize::from(*b)))
            .ok_or(PassportValidationError::Asn1Length(
                ErrorReason::ArithmeticOverflow,
            ))?;
    }
    if value_len < 0x80 {
        return Err(PassportValidationError::Asn1Length(
            ErrorReason::DecodeFailed,
        ));
    }
    Ok((value_len, header_len))
}
