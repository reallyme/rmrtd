// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JPEG, group, tlv};
use rmrtd_core::dg::displayed_images::{
    DisplayedImage, DisplayedImageKind, DisplayedImages, MAX_AGGREGATE_IMAGE_BYTES,
    MAX_DISPLAYED_GROUP_BYTES, MAX_DISPLAYED_IMAGE_BYTES,
};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::dg::{
    dg5::{Dg5Validation, validate_dg5},
    dg6::validate_dg6,
    dg7::{Dg7Validation, validate_dg7},
};
use rmrtd_core::errors::{
    DataGroupId, DataGroupValidationError, DisplayedImageErrorReason as Reason,
};
#[test]
fn every_count_byte_has_a_precise_lds1_disposition() -> Result<(), DataGroupValidationError> {
    for count in 0..=255_u8 {
        for (root, tag) in [(0x65, 0x5f40), (0x67, 0x5f43)] {
            let images = vec![b"x".as_slice(); usize::from(count)];
            let wire = group(root, tag, &[count], &images)?;
            let result = if root == 0x65 {
                validate_dg5(&wire).map(|g| g.image_count())
            } else {
                validate_dg7(&wire).map(|g| g.image_count())
            };
            if (1..=9).contains(&count) {
                assert_eq!(result, Ok(usize::from(count)));
            } else {
                assert_eq!(result, Err(Reason::CountRange.into()));
            }
        }
    }
    Ok(())
}
#[test]
fn constructor_and_parser_bind_image_kind_to_the_container() -> Result<(), DataGroupValidationError>
{
    let portrait = DisplayedImage::new(DisplayedImageKind::Portrait, JPEG)?;
    let signature = DisplayedImage::new(DisplayedImageKind::SignatureOrMark, JPEG)?;
    let dg5 = Dg5Validation::new(vec![portrait.clone()])?;
    assert_eq!(validate_dg5(dg5.raw())?.images()[0].bytes(), JPEG);
    let dg7 = Dg7Validation::new(vec![signature.clone()])?;
    assert_eq!(validate_dg7(dg7.raw())?.images()[0].bytes(), JPEG);
    assert_eq!(
        Dg5Validation::new(vec![signature]).err(),
        Some(Reason::ImageTag.into())
    );
    assert_eq!(
        Dg7Validation::new(vec![portrait]).err(),
        Some(Reason::ImageTag.into())
    );
    assert_eq!(
        Dg5Validation::new(vec![]).err(),
        Some(Reason::CountRange.into())
    );
    Ok(())
}
#[test]
fn standalone_type_mapping_and_encoding_have_literal_known_wire_bytes()
-> Result<(), DataGroupValidationError> {
    for (tag, kind) in [
        (0x5f40, DisplayedImageKind::Portrait),
        (0x5f43, DisplayedImageKind::SignatureOrMark),
    ] {
        let wire = tlv(tag, b"ABC")?;
        let parsed = DisplayedImage::parse(&wire)?;
        assert_eq!(parsed.kind(), kind);
        assert_eq!(parsed.record_length()?, 6);
        assert_eq!(parsed.encode_lds()?.as_slice(), wire);
    }
    assert_eq!(
        DisplayedImageKind::from_tag(0x5f41).err(),
        Some(Reason::ImageTag)
    );
    assert_eq!(
        DisplayedImage::new(DisplayedImageKind::Portrait, b"ABC")?
            .encode_lds()?
            .as_slice(),
        [0x5f, 0x40, 3, b'A', b'B', b'C']
    );
    for (length, prefix) in [
        (0, &[0x5f, 0x40, 0][..]),
        (127, &[0x5f, 0x40, 127]),
        (128, &[0x5f, 0x40, 0x81, 128]),
        (255, &[0x5f, 0x40, 0x81, 255]),
        (256, &[0x5f, 0x40, 0x82, 1, 0]),
        (MAX_DISPLAYED_IMAGE_BYTES, &[0x5f, 0x40, 0x83, 0x10, 0, 0]),
    ] {
        let image = DisplayedImage::new(DisplayedImageKind::Portrait, &vec![b'A'; length])?;
        let encoded = image.encode_lds()?;
        assert!(encoded.starts_with(prefix));
        assert_eq!(encoded.len(), image.record_length()?);
    }
    Ok(())
}
#[test]
fn extra_duplicate_or_missing_children_cannot_hide_behind_count()
-> Result<(), DataGroupValidationError> {
    let body = [tlv(2, &[1])?, tlv(0x5f40, b"A")?, tlv(0x5f40, b"B")?].concat();
    assert_eq!(
        validate_dg5(&tlv(0x65, &body)?).err(),
        Some(Reason::CountMismatch.into())
    );
    let body = [tlv(2, &[1])?, tlv(2, &[1])?].concat();
    assert_eq!(
        validate_dg5(&tlv(0x65, &body)?).err(),
        Some(Reason::ImageTag.into())
    );
    assert_eq!(
        validate_dg5(&group(0x65, 0x5f40, &[2], &[b"A"])?).err(),
        Some(Reason::CountMismatch.into())
    );
    let extra_images = vec![b"A".as_slice(); 255];
    assert_eq!(
        validate_dg5(&group(0x65, 0x5f40, &[1], &extra_images)?).err(),
        Some(Reason::CountMismatch.into())
    );
    Ok(())
}
#[test]
fn per_image_aggregate_and_total_budgets_are_independent() -> Result<(), DataGroupValidationError> {
    let maximum = vec![0; MAX_DISPLAYED_IMAGE_BYTES];
    let wire = group(0x65, 0x5f40, &[1], &[&maximum])?;
    validate_dg5(&wire)?;
    let images = (0..3)
        .map(|_| DisplayedImage::new(DisplayedImageKind::Portrait, &maximum))
        .collect::<Result<Vec<_>, _>>()?;
    let constructed = Dg5Validation::new(images)?;
    let parsed = validate_dg5(constructed.raw())?;
    assert_eq!(parsed.image_count(), 3);
    assert!(parsed.images().iter().all(|image| image.bytes() == maximum));
    let over = MAX_DISPLAYED_IMAGE_BYTES
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(
        validate_dg5(&group(0x65, 0x5f40, &[1], &[&vec![0; over]])?).err(),
        Some(Reason::ImageTooLarge.into())
    );
    let quarter = MAX_AGGREGATE_IMAGE_BYTES
        .checked_div(4)
        .and_then(|n| n.checked_add(1))
        .ok_or(Reason::ArithmeticOverflow)?;
    let image = vec![0; quarter];
    let group = group(0x65, 0x5f40, &[4], &[&image, &image, &image, &image])?;
    assert_eq!(
        validate_dg5(&group).err(),
        Some(Reason::AggregateTooLarge.into())
    );
    let too_large = MAX_DISPLAYED_GROUP_BYTES
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(
        validate_dg5(&vec![0; too_large]).err(),
        Some(Reason::PayloadTooLarge.into())
    );
    Ok(())
}
#[test]
fn complete_received_bytes_and_every_truncation_are_accounted_for()
-> Result<(), DataGroupValidationError> {
    let wire = group(0x65, 0x5f40, &[1], &[JPEG])?;
    for length in 0..wire.len() {
        assert!(validate_dg5(&wire[..length]).is_err());
    }
    let parsed = validate_dg5(&wire)?;
    assert_eq!(parsed.encode_lds()?.as_slice(), wire);
    let mut trailing = wire;
    trailing.extend_from_slice(&[0x65, 0]);
    assert!(validate_dg5(&trailing).is_err());
    Ok(())
}
#[test]
fn dg6_has_an_explicit_reserved_disposition() -> Result<(), DataGroupValidationError> {
    for body in [&[][..], &[2, 1, 0], &[2, 1, 1, 0x5f, 0x40, 0]] {
        let wire = tlv(0x66, body)?;
        assert_eq!(
            validate_dg6(&wire),
            Err(DataGroupValidationError::UnsupportedDataGroup)
        );
        assert_eq!(
            rmrtd_core::parse_data_group(&wire).err(),
            Some(DataGroupValidationError::UnsupportedDataGroup)
        );
    }
    assert_eq!(
        DisplayedImages::new(DataGroupId::Dg6, vec![]).err(),
        Some(Reason::ReservedDataGroup.into())
    );
    Ok(())
}
#[test]
fn top_level_parser_dispatches_portraits_without_signature_relabeling()
-> Result<(), DataGroupValidationError> {
    let parsed = rmrtd_core::parse_data_group(&group(0x65, 0x5f40, &[1], &[JPEG])?)?;
    assert_eq!(parsed.kind, DataGroupId::Dg5);
    match parsed.result {
        rmrtd_core::DataGroupValidationResult::Dg5(value) => {
            assert_eq!(value.images()[0].kind(), DisplayedImageKind::Portrait)
        }
        _ => return Err(Reason::ImageTag.into()),
    }
    Ok(())
}
