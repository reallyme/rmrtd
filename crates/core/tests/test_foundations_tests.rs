// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Retained specification and security regressions; no reference workspace inputs.
use rmrtd_core::DataGroupBuffer;
use rmrtd_core::errors::{BerTlvErrorReason, DataGroupValidationError};
use rmrtd_core::parsing::ber_tlv::{
    MAX_TLV_CHILDREN, MAX_TLV_INPUT_LENGTH, decode_tag_prefix, parse_tlv_children, parse_tlv_exact,
    validate_nested_tlv_der_like, validate_nested_tlv_der_like_with_opaque_tags,
    validate_nested_tlv_der_strict,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn error(reason: BerTlvErrorReason) -> DataGroupValidationError {
    DataGroupValidationError::BerTlv(reason)
}

fn tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    let mut result = vec![tag];
    if value.len() < 128 {
        result.push(
            u8::try_from(value.len()).map_err(|_| error(BerTlvErrorReason::ArithmeticOverflow))?,
        );
    } else {
        let length =
            u32::try_from(value.len()).map_err(|_| error(BerTlvErrorReason::ArithmeticOverflow))?;
        let bytes = length.to_be_bytes();
        let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(0);
        let suffix = &bytes[start..];
        let width =
            u8::try_from(suffix.len()).map_err(|_| error(BerTlvErrorReason::ArithmeticOverflow))?;
        result.push(0x80 | width);
        result.extend_from_slice(suffix);
    }
    result.extend_from_slice(value);
    Ok(result)
}

#[test]
fn envelope_rejects_truncated_values_and_trailing_bytes() {
    for (input, reason) in [
        (
            include_bytes!("../../../vectors/negative/lds_declared_length_truncated.bin")
                .as_slice(),
            BerTlvErrorReason::TruncatedValue,
        ),
        (
            &[0x61, 0x00, 0x04, 0x00][..],
            BerTlvErrorReason::TrailingData,
        ),
    ] {
        assert_eq!(DataGroupBuffer::new(input).err(), Some(error(reason)));
    }
}

#[test]
fn cursor_uses_full_identifier_rules_and_exact_body_view() -> Result<(), DataGroupValidationError> {
    let raw = *include_bytes!("../../../vectors/positive/lds_multibyte_envelope.bin");
    let mut cursor = DataGroupBuffer::new(&raw)?;
    assert_eq!(cursor.raw(), &raw);
    assert_eq!(cursor.body(), &raw[3..]);
    assert_eq!(cursor.get_next_tag()?, 0x8F);
    assert_eq!(cursor.get_next_value()?.as_slice(), &[0xAA]);
    assert_eq!(cursor.get_next_tag()?, 0x5F1F);
    assert!(cursor.get_next_value()?.is_empty());
    assert_eq!(cursor.position(), raw.len());
    cursor.reset_to_body_start();
    assert_eq!(cursor.position(), 3);
    assert_eq!(decode_tag_prefix(&raw)?, (0x7F61, 2));
    Ok(())
}

#[test]
fn failed_tag_or_value_reads_do_not_advance_cursor() -> Result<(), DataGroupValidationError> {
    let mut marker = DataGroupBuffer::new(&[0x61, 0x02, 0x00, 0x00])?;
    let marker_position = marker.position();
    assert_eq!(
        marker.get_next_tag(),
        Err(error(BerTlvErrorReason::EndOfContents))
    );
    assert_eq!(marker.position(), marker_position);
    let mut cursor = DataGroupBuffer::new(&[0x61, 0x02, 0x5F, 0x81])?;
    let position = cursor.position();
    assert_eq!(
        cursor.get_next_tag(),
        Err(error(BerTlvErrorReason::TruncatedTag))
    );
    assert_eq!(cursor.position(), position);

    let mut cursor = DataGroupBuffer::new(&[0x61, 0x03, 0x5F, 0x1F, 0x05])?;
    assert_eq!(cursor.get_next_tag()?, 0x5F1F);
    let position = cursor.position();
    assert_eq!(
        cursor.get_next_value().err(),
        Some(error(BerTlvErrorReason::TruncatedValue))
    );
    assert_eq!(cursor.position(), position);
    Ok(())
}

#[test]
fn flat_child_limit_is_enforced_before_unbounded_growth() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        parse_tlv_children(&[0x04, 0x00].repeat(MAX_TLV_CHILDREN))?.len(),
        MAX_TLV_CHILDREN
    );
    let count = MAX_TLV_CHILDREN
        .checked_add(1)
        .ok_or(error(BerTlvErrorReason::ArithmeticOverflow))?;
    assert_eq!(
        parse_tlv_children(&[0x04, 0x00].repeat(count)).err(),
        Some(error(BerTlvErrorReason::TooManyChildren))
    );
    Ok(())
}

#[test]
fn recursive_child_and_total_node_budgets_are_independent() -> Result<(), DataGroupValidationError>
{
    let too_wide = tlv(0x30, &[0x04, 0x00].repeat(65))?;
    assert_eq!(
        validate_nested_tlv_der_strict(&too_wide, 8),
        Err(error(BerTlvErrorReason::TooManyChildren))
    );
    let branch = tlv(0x30, &[0x04, 0x00].repeat(MAX_TLV_CHILDREN))?;
    // 63 branches of 65 nodes plus the root exactly fill the 4096-node budget.
    let branches = MAX_TLV_CHILDREN
        .checked_sub(1)
        .ok_or(error(BerTlvErrorReason::ArithmeticOverflow))?;
    validate_nested_tlv_der_strict(&tlv(0x30, &branch.repeat(branches))?, 8)?;
    let tree = tlv(0x30, &branch.repeat(MAX_TLV_CHILDREN))?;
    assert_eq!(
        validate_nested_tlv_der_strict(&tree, 8),
        Err(error(BerTlvErrorReason::TooManyNodes))
    );
    Ok(())
}

#[test]
fn depth_limit_validation_and_exact_boundary_are_explicit() -> Result<(), DataGroupValidationError>
{
    for depth in [0, 33, usize::MAX] {
        assert_eq!(
            validate_nested_tlv_der_strict(&[0x30, 0x00], depth),
            Err(error(BerTlvErrorReason::InvalidDepthLimit))
        );
    }
    let mut nested = vec![0x04, 0x00];
    for _ in 0..8 {
        nested = tlv(0xA0, &nested)?;
    }
    validate_nested_tlv_der_strict(&nested, 8)?;
    assert_eq!(
        validate_nested_tlv_der_strict(&tlv(0xA0, &nested)?, 8),
        Err(error(BerTlvErrorReason::DepthExceeded))
    );
    Ok(())
}

#[test]
fn input_limit_is_checked_before_owned_copy_or_child_allocation()
-> Result<(), DataGroupValidationError> {
    let length = MAX_TLV_INPUT_LENGTH
        .checked_add(1)
        .ok_or(error(BerTlvErrorReason::ArithmeticOverflow))?;
    let oversized = vec![0; length];
    assert_eq!(
        DataGroupBuffer::new(&oversized).err(),
        Some(error(BerTlvErrorReason::InputTooLarge))
    );
    assert_eq!(
        parse_tlv_children(&oversized).err(),
        Some(error(BerTlvErrorReason::InputTooLarge))
    );
    Ok(())
}

#[test]
fn lds_and_der_identifier_minimality_are_distinct() -> Result<(), DataGroupValidationError> {
    let lds_version = [0x5F, 0x01, 0x00];
    assert_eq!(parse_tlv_exact(&lds_version)?.tag, 0x5F01);
    validate_nested_tlv_der_like(&lds_version, 8)?;
    assert_eq!(
        validate_nested_tlv_der_strict(&lds_version, 8),
        Err(error(BerTlvErrorReason::NonMinimalTag))
    );
    Ok(())
}

#[test]
fn opaque_biometrics_are_only_opaque_under_explicit_lds_policy()
-> Result<(), DataGroupValidationError> {
    let input = [0x7F, 0x2E, 0x01, 0xFF];
    validate_nested_tlv_der_like_with_opaque_tags(&input, 8, &[0x7F2E])?;
    assert_eq!(
        validate_nested_tlv_der_strict(&input, 8),
        Err(error(BerTlvErrorReason::TruncatedTag))
    );
    Ok(())
}

#[test]
fn strict_der_accepts_canonical_primitive_boundaries() -> Result<(), DataGroupValidationError> {
    for input in [
        &[0x01, 0x01, 0x00][..],
        &[0x01, 0x01, 0xFF][..],
        &[0x02, 0x01, 0x00][..],
        &[0x02, 0x01, 0x80][..],
        &[0x02, 0x02, 0x00, 0x80][..],
        &[0x02, 0x02, 0xFF, 0x7F][..],
        &[0x03, 0x01, 0x00][..],
        &[0x03, 0x02, 0x07, 0x80][..],
        &[0x05, 0x00][..],
        &[0x06, 0x01, 0x00][..],
        &[0x06, 0x03, 0x88, 0x37, 0x03][..],
        &[0x30, 0x00][..],
    ] {
        validate_nested_tlv_der_strict(input, 8)?;
    }
    Ok(())
}

#[test]
fn strict_der_rejects_noncanonical_values_with_precise_reasons() {
    for (input, reason) in [
        (&[0x21, 0x00][..], BerTlvErrorReason::ConstructedPrimitive),
        (&[0x10, 0x00][..], BerTlvErrorReason::PrimitiveContainer),
        (&[0x01, 0x01, 0x01][..], BerTlvErrorReason::InvalidBoolean),
        (&[0x02, 0x00][..], BerTlvErrorReason::InvalidInteger),
        (
            &[0x02, 0x02, 0x00, 0x01][..],
            BerTlvErrorReason::InvalidInteger,
        ),
        (
            &[0x02, 0x02, 0xFF, 0xFF][..],
            BerTlvErrorReason::InvalidInteger,
        ),
        (&[0x03, 0x01, 0x01][..], BerTlvErrorReason::InvalidBitString),
        (
            &[0x03, 0x02, 0x07, 0x81][..],
            BerTlvErrorReason::InvalidBitString,
        ),
        (
            &[0x03, 0x02, 0x08, 0x00][..],
            BerTlvErrorReason::InvalidBitString,
        ),
        (&[0x05, 0x01, 0x00][..], BerTlvErrorReason::InvalidNull),
        (
            &[0x06, 0x00][..],
            BerTlvErrorReason::InvalidObjectIdentifier,
        ),
        (
            &[0x06, 0x02, 0x80, 0x00][..],
            BerTlvErrorReason::InvalidObjectIdentifier,
        ),
        (
            &[0x06, 0x01, 0x81][..],
            BerTlvErrorReason::InvalidObjectIdentifier,
        ),
        (&[0x00, 0x00][..], BerTlvErrorReason::EndOfContents),
    ] {
        assert_eq!(validate_nested_tlv_der_strict(input, 8), Err(error(reason)));
    }
}

#[test]
fn protected_buffers_and_views_do_not_disclose_debug_payloads()
-> Result<(), DataGroupValidationError> {
    fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
    zeroizes_on_drop::<DataGroupBuffer>();
    zeroizes_on_drop::<rmrtd_core::memory::SensitiveBytes>();
    let raw = tlv(0x61, b"SYNTHETIC_PRIVATE_DATA")?;
    let mut buffer = DataGroupBuffer::new(&raw)?;
    let view = parse_tlv_exact(&raw)?;
    assert!(!format!("{buffer:?} {view:?}").contains("SYNTHETIC_PRIVATE_DATA"));
    buffer.zeroize();
    assert!(buffer.raw().is_empty());
    assert!(buffer.body().is_empty());
    Ok(())
}

#[test]
fn empty_expected_tag_sets_have_a_typed_error() {
    assert_eq!(
        DataGroupBuffer::verify_tag_one_of(0x61, &[]),
        Err(error(BerTlvErrorReason::EmptyExpectedTags))
    );
}
