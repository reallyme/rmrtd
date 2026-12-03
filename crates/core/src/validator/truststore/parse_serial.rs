// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::{ErrorReason, PassportValidationError, SerialBytes};

// The legacy index may include the sign octet before a 20-octet magnitude.
const MAX_INDEX_SERIAL_OCTETS: usize = 21;

pub fn serial_bytes_from_raw(serial: &[u8]) -> Result<SerialBytes, PassportValidationError> {
    serial_from_magnitude(der_serial_magnitude(serial).map_err(invalid_serial)?)
}

/// X.690 §8.3.2 encodes INTEGER as signed. RFC 5280 §4.1.2.2 uses a
/// positive serial. Strip the sign octet only after checking the wire value.
pub(crate) fn der_serial_magnitude(serial: &[u8]) -> Result<&[u8], ErrorReason> {
    match serial {
        [] => Err(ErrorReason::InvalidLength),
        [0, next, ..] if next & 0x80 != 0 => Ok(&serial[1..]),
        [0, _, ..] => Err(ErrorReason::InvalidInput),
        [first, ..] if first & 0x80 != 0 => Err(ErrorReason::InvalidInput),
        _ => Ok(serial),
    }
}

pub(super) fn serial_from_asn1_integer(
    serial: &openssl::asn1::Asn1IntegerRef,
    context: crate::errors::ValidationContext,
) -> Result<SerialBytes, PassportValidationError> {
    let number = serial.to_bn().map_err(|error| {
        super::openssl_x509::x509_error(context, super::openssl_x509::openssl_reason(&error))
    })?;
    if number.is_negative() {
        return Err(invalid_serial(ErrorReason::InvalidInput));
    }
    if number.num_bits() == 0 {
        return serial_from_magnitude(&[0]);
    }
    serial_from_magnitude(zeroize::Zeroizing::new(number.to_vec()).as_slice())
}

fn serial_from_magnitude(serial: &[u8]) -> Result<SerialBytes, PassportValidationError> {
    SerialBytes::from_slice(serial).map_err(invalid_serial)
}

fn invalid_serial(reason: ErrorReason) -> PassportValidationError {
    PassportValidationError::InvalidField {
        field: crate::errors::ValidationContext::TruststoreSerial,
        reason,
    }
}

pub fn serial_bytes_from_hex(hex_bytes: &[u8]) -> Result<SerialBytes, PassportValidationError> {
    let (octets, trailing) = hex_bytes.as_chunks::<2>();
    if !trailing.is_empty() || octets.is_empty() || octets.len() > MAX_INDEX_SERIAL_OCTETS {
        return Err(invalid_serial(ErrorReason::InvalidLength));
    }

    // Legacy publications can contain either the DER sign octet or the
    // OpenSSL magnitude. Normalize both encodings before checking the index.
    let mut scratch = zeroize::Zeroizing::new([0; MAX_INDEX_SERIAL_OCTETS]);
    let decoded = &mut scratch[..octets.len()];
    for (byte, &[high, low]) in decoded.iter_mut().zip(octets) {
        *byte = (decode_hex_nibble(high)? << 4) | decode_hex_nibble(low)?;
    }

    let magnitude = match &*decoded {
        [0, next, ..] if next & 0x80 != 0 => &decoded[1..],
        [0, _, ..] => return Err(invalid_serial(ErrorReason::InvalidInput)),
        _ => decoded,
    };
    serial_from_magnitude(magnitude)
}

fn decode_hex_nibble(input: u8) -> Result<u8, PassportValidationError> {
    match input {
        b'0'..=b'9' => Ok(input - b'0'),
        b'a'..=b'f' => Ok((input - b'a') + 10),
        b'A'..=b'F' => Ok((input - b'A') + 10),
        _ => Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::TruststoreSerial,
            reason: ErrorReason::InvalidInput,
        }),
    }
}

#[cfg(test)]
#[path = "tests/test_serial.rs"]
mod tests;
