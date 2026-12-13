// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{JPEG, header, image, record};
use proptest::prelude::{TestCaseError, any, prop, prop_assert_eq, proptest};
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{
    FaceImageView, FaceRecord, FaceRecordView, MAX_FACE_IMAGE_BYTES, MAX_FACE_IMAGES,
    MAX_FACE_LANDMARKS, MAX_FACE_RECORD_BYTES,
};

#[test]
fn bounded_reading_enforces_image_and_landmark_counts() -> Result<(), Reason> {
    let count = usize::from(MAX_FACE_IMAGES)
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    let block = image(&header(0), &[], JPEG)?;
    let received = record(&vec![block; count])?;
    assert_eq!(
        FaceRecordView::read(&received).err(),
        Some(Reason::ImageCount)
    );

    let count = usize::from(MAX_FACE_LANDMARKS)
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    let point = [1, 0x21, 0, 1, 0, 1, 0, 0];
    let block = image(&header(0), &vec![point; count], JPEG)?;
    assert_eq!(
        FaceImageView::read(&block).err(),
        Some(Reason::LandmarkCount)
    );
    Ok(())
}

#[test]
fn bounded_reading_enforces_encoded_byte_limits() -> Result<(), Reason> {
    let size = MAX_FACE_RECORD_BYTES
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    let received = vec![0; size];
    assert_eq!(
        FaceRecordView::read(&received).err(),
        Some(Reason::RecordTooLarge)
    );

    let size = MAX_FACE_IMAGE_BYTES
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    let block = image(&header(0), &[], &vec![0; size])?;
    let received = record(&[block])?;
    assert_eq!(
        FaceRecordView::read(&received).err(),
        Some(Reason::ImageTooLarge)
    );
    Ok(())
}

#[test]
fn declared_counts_require_enough_bytes_before_views_are_reserved() -> Result<(), Reason> {
    let mut block = image(&header(0), &[], JPEG)?;
    block[4..6].copy_from_slice(&MAX_FACE_LANDMARKS.to_be_bytes());
    assert_eq!(FaceImageView::read(&block).err(), Some(Reason::Truncated));

    let mut received = record(&[image(&header(0), &[], JPEG)?])?;
    received[12..14].copy_from_slice(&MAX_FACE_IMAGES.to_be_bytes());
    assert_eq!(
        FaceRecordView::read(&received).err(),
        Some(Reason::Truncated)
    );
    Ok(())
}

proptest! {
    #[test]
    fn bounded_structures_retain_arbitrary_metadata_before_validation(
        images in prop::collection::vec(
            (
                any::<[u8; 26]>(),
                prop::collection::vec(any::<[u8; 8]>(), 0..32),
                prop::collection::vec(any::<u8>(), 0..4096),
            ),
            1..=usize::from(MAX_FACE_IMAGES),
        ),
    ) {
        // All generated fields are synthetic, including unknown metadata codes.
        // Different image/point sizes also exercise every following block offset.
        let blocks = images.iter()
            .map(|(attributes, points, payload)| image(attributes, points, payload))
            .collect::<Result<Vec<_>, Reason>>()
            .map_err(|_| TestCaseError::fail("synthetic image framing"))?;
        let raw = record(&blocks)
            .map_err(|_| TestCaseError::fail("synthetic record framing"))?;
        let owner = FaceRecord::read(&raw)
            .map_err(|_| TestCaseError::fail("bounded evidence rejected"))?;
        let view = owner.view()
            .map_err(|_| TestCaseError::fail("bounded view rejected"))?;
        prop_assert_eq!(view.images().len(), images.len());
        prop_assert_eq!(view.parsed_length(), raw.len());
        prop_assert_eq!(owner.raw(), raw.as_slice());
        for (actual, (attributes, points, payload)) in view.images().iter().zip(&images) {
            prop_assert_eq!(actual.image_bytes(), payload.as_slice());
            prop_assert_eq!(actual.header().facial_bytes(), &attributes[..14]);
            prop_assert_eq!(actual.header().image_info_bytes(), &attributes[14..]);
            prop_assert_eq!(actual.landmarks().len(), points.len());
            for (actual, expected) in actual.landmarks().iter().zip(points) {
                prop_assert_eq!(actual.raw(), expected);
            }
        }

    }
}
