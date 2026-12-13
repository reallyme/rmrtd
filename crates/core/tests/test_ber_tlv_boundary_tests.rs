// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use proptest as prop;
use proptest::prelude::{Just, any};
use proptest::{prop_assert_eq, prop_oneof, proptest};
use rmrtd_core::errors::{BerTlvErrorReason, DataGroupValidationError, ErrorReason};
use rmrtd_core::parsing::ber_tlv::{
    decode_definite_length_prefix, parse_tlv_children, parse_tlv_exact,
    validate_nested_tlv_der_like, validate_nested_tlv_der_strict,
};

fn tag_too_long() -> DataGroupValidationError {
    DataGroupValidationError::BerTlv(BerTlvErrorReason::TagTooLong)
}

#[test]
fn rejects_identifiers_that_cannot_be_represented_without_truncation() {
    // The parser stores the complete wire identifier in a u32. Accepting a fifth
    // octet discards the class/constructed octet and changes the tag's identity.
    for input in [
        &[0x1F, 0x81, 0x81, 0x81, 0x1F, 0x00][..],
        &[0x1F, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00][..],
    ] {
        assert_eq!(parse_tlv_exact(input).err(), Some(tag_too_long()));
        assert_eq!(parse_tlv_children(input).err(), Some(tag_too_long()));
        assert_eq!(validate_nested_tlv_der_like(input, 8), Err(tag_too_long()));
        assert_eq!(
            validate_nested_tlv_der_strict(input, 8),
            Err(tag_too_long())
        );
    }
}

#[test]
fn accepts_wire_identifiers_at_each_supported_width() -> Result<(), DataGroupValidationError> {
    for (input, expected_tag) in [
        (&[0x04, 0x01, 0xAA][..], 0x04),
        (&[0x5F, 0x1F, 0x01, 0xAA][..], 0x5F1F),
        (&[0x5F, 0x81, 0x1F, 0x01, 0xAA][..], 0x5F811F),
        (&[0xDF, 0xFF, 0xFF, 0x7F, 0x01, 0xAA][..], 0xDFFFFF7F),
    ] {
        let parsed = parse_tlv_exact(input)?;
        assert_eq!(parsed.tag, expected_tag);
        assert_eq!(parsed.value, &[0xAA]);
    }
    Ok(())
}

#[test]
fn consumes_positive_and_negative_identifier_vectors() -> Result<(), DataGroupValidationError> {
    let valid =
        hex::decode(include_str!("../../../vectors/positive/ber_tlv_max_identifier.hex").trim())
            .map_err(|_| DataGroupValidationError::BerTlvBoundary(ErrorReason::InvalidInput))?;
    let invalid = hex::decode(
        include_str!("../../../vectors/negative/ber_tlv_truncated_identifier.hex").trim(),
    )
    .map_err(|_| DataGroupValidationError::BerTlvBoundary(ErrorReason::InvalidInput))?;
    let parsed = parse_tlv_exact(&valid)?;
    assert_eq!(parsed.tag, 0xDFFFFF7F);
    assert!(parsed.value.is_empty());
    assert_eq!(parse_tlv_exact(&invalid).err(), Some(tag_too_long()));
    assert_eq!(tag_too_long().stable_code(), "DG_INVALID_BER_TLV");
    Ok(())
}

#[test]
fn rejects_oversized_identifier_inside_a_constructed_container() {
    let input = [0x30, 0x06, 0x1F, 0x81, 0x81, 0x81, 0x1F, 0x00];
    assert_eq!(validate_nested_tlv_der_like(&input, 8), Err(tag_too_long()));
    assert_eq!(
        validate_nested_tlv_der_strict(&input, 8),
        Err(tag_too_long())
    );
}

#[test]
fn rejects_maximum_wire_length_when_no_value_is_present() {
    let input = [0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
    let result = parse_tlv_exact(&input);
    // A 32-bit host must reject header + value overflow before slicing; a
    // wider host reaches the ordinary truncated-value rejection instead.
    if usize::try_from(u32::MAX)
        .ok()
        .and_then(|length| length.checked_add(input.len()))
        .is_none()
    {
        assert_eq!(
            result.err(),
            Some(DataGroupValidationError::BerTlv(
                BerTlvErrorReason::ArithmeticOverflow
            ))
        );
    } else {
        assert!(matches!(result, Err(DataGroupValidationError::BerTlv(_))));
    }
}

#[test]
fn accepts_definite_length_boundaries() -> Result<(), DataGroupValidationError> {
    for (prefix, length) in [
        (&[0x00][..], 0_usize),
        (&[0x7F][..], 127),
        (&[0x81, 0x80][..], 128),
        (&[0x81, 0xFF][..], 255),
        (&[0x82, 0x01, 0x00][..], 256),
        (&[0x82, 0xFF, 0xFF][..], 65_535),
        (&[0x83, 0x01, 0x00, 0x00][..], 65_536),
    ] {
        assert_eq!(
            decode_definite_length_prefix(prefix)?,
            (length, prefix.len())
        );
        let mut input = vec![0x04];
        input.extend_from_slice(prefix);
        input.extend(std::iter::repeat_n(0xAA, length));
        assert_eq!(parse_tlv_exact(&input)?.value.len(), length);
    }
    Ok(())
}

#[test]
fn rejects_truncated_identifiers_and_length_fields() {
    for input in [
        &[0x1F][..],
        &[0x1F, 0x81][..],
        &[0x1F, 0x81, 0x81][..],
        &[0x1F, 0x81, 0x81, 0x81][..],
        &[0x04][..],
        &[0x04, 0x82, 0x01][..],
        &[0x04, 0x84, 0x01, 0x00, 0x00][..],
    ] {
        assert!(matches!(
            parse_tlv_exact(input),
            Err(DataGroupValidationError::BerTlv(_))
        ));
    }
}

proptest! {
    #[test]
    fn rejects_arbitrary_oversized_wire_identifiers(
        leading in prop_oneof![Just(0x1F_u8), Just(0x5F_u8), Just(0x9F_u8), Just(0xDF_u8)],
        first in 0x81_u8..=0xFF,
        middle in prop::collection::vec(0x80_u8..=0xFF, 2..12),
        last in 0_u8..=0x7F,
    ) {
        let mut input = vec![leading, first];
        input.extend_from_slice(&middle);
        input.extend_from_slice(&[last, 0x00]);
        prop_assert_eq!(parse_tlv_exact(&input).err(), Some(tag_too_long()));
    }

    #[test]
    fn untrusted_input_does_not_panic(
        input in prop::collection::vec(any::<u8>(), 0..2048),
        depth in 0_usize..=34,
    ) {
        let _ = parse_tlv_exact(&input);
        let _ = parse_tlv_children(&input);
        let _ = decode_definite_length_prefix(&input);
        let _ = validate_nested_tlv_der_like(&input, depth);
        let _ = validate_nested_tlv_der_strict(&input, depth);
    }
}
