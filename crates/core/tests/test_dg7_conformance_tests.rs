// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::dg5::validate_dg5;
use rmrtd_core::dg::dg7::validate_dg7;
use rmrtd_core::dg::displayed_images::{DisplayedImageKind, MAX_DISPLAYED_IMAGE_BYTES};
use rmrtd_core::dg::encoding::encode_lds_envelope;
use rmrtd_core::errors::DisplayedImageErrorReason as Reason;
use rmrtd_core::models::image_inspection::ImageInspectionPolicy;
use rmrtd_core::{
    DataGroupId, DataGroupValidationError, DataGroupValidationResult, parse_data_group,
};
fn tlv(tag: u32, value: &[u8]) -> Result<Vec<u8>, DataGroupValidationError> {
    Ok(encode_lds_envelope(tag, value)?.to_vec())
}
fn group(
    root: u32,
    tag: u32,
    count: &[u8],
    images: &[&[u8]],
) -> Result<Vec<u8>, DataGroupValidationError> {
    let mut body = tlv(2, count)?;
    for image in images {
        body.extend_from_slice(&tlv(tag, image)?);
    }
    tlv(root, &body)
}
#[test]
fn parses_signature_evidence_without_claiming_image_decoding()
-> Result<(), DataGroupValidationError> {
    let wire = group(0x67, 0x5f43, &[1], &[b"opaque"])?;
    let parsed = validate_dg7(&wire)?;
    assert_eq!(parsed.image_count(), 1);
    assert_eq!(
        parsed.images()[0].kind(),
        DisplayedImageKind::SignatureOrMark
    );
    assert_eq!(parsed.images()[0].bytes(), b"opaque");
    assert_eq!(parsed.raw(), wire);
    assert_eq!(
        parsed.images()[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(Reason::UnknownFormat)
    );
    Ok(())
}
#[test]
fn rejects_dg7_when_first_child_tag_is_not_count() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        validate_dg7(&tlv(0x67, &tlv(3, &[1])?)?).err(),
        Some(DataGroupValidationError::UnexpectedTag {
            expected: 2,
            actual: 3
        })
    );
    Ok(())
}
#[test]
fn rejects_unknown_displayed_image_tag() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        validate_dg7(&group(0x67, 0x5f44, &[1], &[b"x"])?).err(),
        Some(Reason::ImageTag.into())
    );
    Ok(())
}
#[test]
fn portrait_tag_is_bound_to_dg5_and_rejected_in_dg7() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        validate_dg7(&group(0x67, 0x5f40, &[1], &[b"portrait"])?).err(),
        Some(Reason::ImageTag.into())
    );
    assert_eq!(
        validate_dg5(&group(0x65, 0x5f40, &[1], &[b"portrait"])?)?.images()[0].kind(),
        DisplayedImageKind::Portrait
    );
    Ok(())
}
#[test]
fn jpeg_prefix_alone_is_not_successful_inspection() -> Result<(), DataGroupValidationError> {
    let parsed = validate_dg7(&group(0x67, 0x5f43, &[1], &[&[0xff, 0xd8, 0xff, 0xe0]])?)?;
    assert_eq!(
        parsed.images()[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(Reason::InvalidImage)
    );
    Ok(())
}
#[test]
fn top_level_parser_dispatches_signature_container() -> Result<(), DataGroupValidationError> {
    let wire = group(0x67, 0x5f43, &[1], &[b"signature"])?;
    let parsed = parse_data_group(&wire)?;
    assert_eq!(parsed.kind, DataGroupId::Dg7);
    match parsed.result {
        DataGroupValidationResult::Dg7(record) => {
            assert_eq!(record.images()[0].bytes(), b"signature")
        }
        _ => return Err(Reason::ImageTag.into()),
    }
    Ok(())
}
#[test]
fn displayed_count_requires_one_byte() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        validate_dg7(&group(0x67, 0x5f43, &[1, 2], &[b"x"])?).err(),
        Some(Reason::CountLength.into())
    );
    Ok(())
}
#[test]
fn multiple_signature_images_preserve_each_payload() -> Result<(), DataGroupValidationError> {
    let parsed = validate_dg7(&group(0x67, 0x5f43, &[2], &[b"first", b"second"])?)?;
    assert_eq!(parsed.image_count(), 2);
    assert_eq!(parsed.images()[0].bytes(), b"first");
    assert_eq!(parsed.images()[1].bytes(), b"second");
    Ok(())
}
#[test]
fn count_cannot_exceed_complete_image_children() -> Result<(), DataGroupValidationError> {
    assert_eq!(
        validate_dg7(&group(0x67, 0x5f43, &[2], &[b"x"])?).err(),
        Some(Reason::CountMismatch.into())
    );
    Ok(())
}
#[test]
fn mixed_portrait_and_signature_tags_are_rejected() -> Result<(), DataGroupValidationError> {
    let body = [tlv(2, &[2])?, tlv(0x5f43, b"one")?, tlv(0x5f40, b"two")?].concat();
    assert_eq!(
        validate_dg7(&tlv(0x67, &body)?).err(),
        Some(Reason::ImageTag.into())
    );
    Ok(())
}
#[test]
fn oversized_image_rejects_before_evidence_copy() -> Result<(), DataGroupValidationError> {
    let over = MAX_DISPLAYED_IMAGE_BYTES
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(
        validate_dg7(&group(0x67, 0x5f43, &[1], &[&vec![0; over]])?).err(),
        Some(Reason::ImageTooLarge.into())
    );
    Ok(())
}
#[test]
fn nested_objects_cannot_replace_the_count_field() -> Result<(), DataGroupValidationError> {
    let mut nested = tlv(4, &[])?;
    for _ in 0..24 {
        nested = tlv(0xa0, &nested)?;
    }
    assert_eq!(
        validate_dg7(&tlv(0x67, &nested)?).err(),
        Some(DataGroupValidationError::UnexpectedTag {
            expected: 2,
            actual: 0xa0
        })
    );
    Ok(())
}
#[test]
fn image_payload_is_opaque_to_lds_parsing() -> Result<(), DataGroupValidationError> {
    let mut nested = tlv(4, &[])?;
    for _ in 0..24 {
        nested = tlv(0xa0, &nested)?;
    }
    let parsed = validate_dg5(&group(0x65, 0x5f40, &[1], &[&nested])?)?;
    assert_eq!(parsed.images()[0].bytes(), nested);
    assert_eq!(
        parsed.images()[0]
            .inspect(ImageInspectionPolicy::default())
            .err(),
        Some(Reason::UnknownFormat)
    );
    Ok(())
}
