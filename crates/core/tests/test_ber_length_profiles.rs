// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::errors::{BerTlvErrorReason, DataGroupValidationError};
use rmrtd_core::parsing::ber_tlv::{
    decode_definite_length_prefix, parse_tlv_exact, validate_nested_tlv_der_strict,
};

#[test]
fn ber_lengths_accept_redundancy_while_der_requires_minimality()
-> Result<(), DataGroupValidationError> {
    for length in [0_usize, 1, 127, 128, 255, 256] {
        for octets in 1..=4_usize {
            let encoded = u32::try_from(length)
                .map_err(|_| DataGroupValidationError::InvalidAsn1Value)?
                .to_be_bytes();
            let start = encoded
                .len()
                .checked_sub(octets)
                .ok_or(DataGroupValidationError::InvalidAsn1Value)?;
            if encoded[..start].iter().any(|byte| *byte != 0) {
                continue;
            }
            let width =
                u8::try_from(octets).map_err(|_| DataGroupValidationError::InvalidAsn1Value)?;
            let mut prefix = vec![0x80 | width];
            prefix.extend_from_slice(&encoded[start..]);
            assert_eq!(
                decode_definite_length_prefix(&prefix)?,
                (length, prefix.len())
            );
            let mut tlv = vec![0x04];
            tlv.extend_from_slice(&prefix);
            tlv.extend(std::iter::repeat_n(0x7a, length));
            assert_eq!(parse_tlv_exact(&tlv)?.value.len(), length);
            let der = validate_nested_tlv_der_strict(&tlv, 4);
            if length < 128 || encoded[start] == 0 {
                assert_eq!(
                    der,
                    Err(DataGroupValidationError::BerTlv(
                        BerTlvErrorReason::NonMinimalLength
                    ))
                );
            } else {
                assert_eq!(der, Ok(()));
            }
        }
    }
    Ok(())
}

#[test]
fn der_length_checks_cover_nested_context_specific_and_high_numbered_values() {
    for input in [
        &[0x30, 4, 0x80, 0x81, 1, 0][..],
        &[0x30, 5, 0x9f, 0x20, 0x81, 1, 0][..],
        &[0xa0, 0x81, 0][..],
        &[0x9f, 0x20, 0x82, 0, 0][..],
    ] {
        assert_eq!(
            validate_nested_tlv_der_strict(input, 4),
            Err(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::NonMinimalLength
            ))
        );
    }
}
