// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{serial_bytes_from_hex, serial_bytes_from_raw, serial_from_asn1_integer};
use crate::errors::{ErrorReason, PassportValidationError, ValidationContext};
use openssl::bn::BigNum;

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("failed to construct an OpenSSL serial fixture")]
    SerialFixture,
    #[error(transparent)]
    Passport(#[from] PassportValidationError),
}

impl From<openssl::error::ErrorStack> for TestError {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::SerialFixture
    }
}

#[test]
fn der_and_openssl_serials_and_legacy_indexes_share_one_magnitude() -> Result<(), TestError> {
    for (wire, magnitude, indexed) in [
        (&[0][..], &b"\0"[..], &b"00"[..]),
        (&[0x7f], &b"\x7f"[..], &b"7f"[..]),
        (&[0, 0x80], &b"\x80"[..], &b"0080"[..]),
        (&[0, 0x80], &b"\x80"[..], &b"80"[..]),
    ] {
        let provider = BigNum::from_slice(magnitude)?.to_asn1_integer()?;
        let native = serial_bytes_from_raw(wire)?;
        assert_eq!(native.as_slice(), magnitude);
        assert_eq!(native, serial_bytes_from_hex(indexed)?);
        assert_eq!(
            native,
            serial_from_asn1_integer(&provider, ValidationContext::TruststoreSerial)?
        );
    }
    Ok(())
}

#[test]
fn negative_and_noncanonical_der_serials_are_rejected() -> Result<(), TestError> {
    for raw in [b"\x80".as_slice(), b"\x00\x7f", b"\xff"] {
        assert!(matches!(
            serial_bytes_from_raw(raw),
            Err(PassportValidationError::InvalidField {
                field: ValidationContext::TruststoreSerial,
                reason: ErrorReason::InvalidInput,
            })
        ));
    }
    let mut negative = BigNum::from_u32(128)?;
    negative.set_negative(true);
    let negative = negative.to_asn1_integer()?;
    assert!(serial_from_asn1_integer(&negative, ValidationContext::TruststoreSerial,).is_err());
    Ok(())
}

#[test]
fn malformed_and_oversized_index_serials_have_typed_errors() {
    for (hex, expected) in [
        (b"".as_slice(), ErrorReason::InvalidLength),
        (b"0", ErrorReason::InvalidLength),
        (b"GG", ErrorReason::InvalidInput),
        (b"007F", ErrorReason::InvalidInput),
        (&[b'A'; 44], ErrorReason::InvalidLength),
    ] {
        assert!(matches!(
            serial_bytes_from_hex(hex),
            Err(PassportValidationError::InvalidField {
                field: ValidationContext::TruststoreSerial,
                reason,
            }) if reason == expected
        ));
    }
}
