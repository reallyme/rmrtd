// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::{J2K, JP2, JPEG, header, image, record};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::FaceErrorReason as Reason;
use rmrtd_core::models::face_record::{
    FaceImage, FaceImageHeader, FaceImageView, FaceRecord, FaceRecordView, Landmark,
    MAX_FACE_IMAGE_BYTES, MAX_FACE_IMAGES, MAX_FACE_LANDMARKS, MAX_FACE_RECORD_BYTES,
};
#[test]
fn retained_literal_multiple_image_fixture_preserves_landmarks_and_payloads()
-> Result<(), rmrtd_core::DataGroupValidationError> {
    let wire =
        hex::decode(include_str!("../../../../vectors/positive/face_record_multiple.hex").trim())
            .map_err(|_| {
            rmrtd_core::DataGroupValidationError::InvalidContent(
                rmrtd_core::errors::ValidationContext::TestVectorHexDecode,
            )
        })?;
    let view = FaceRecordView::parse(&wire)?;
    assert_eq!(view.images().len(), 2);
    assert_eq!(view.images()[0].image_bytes(), JPEG);
    assert_eq!(view.images()[1].image_bytes(), JP2);
    for image in view.images() {
        assert_eq!(
            image.landmarks()[0].raw(),
            [1, 0x21, 0, 1, 0, 1, 0x12, 0x34]
        );
    }
    Ok(())
}
#[test]
fn real_codec_images_have_exact_literal_fac_headers_and_lengths() -> Result<(), Reason> {
    for (encoding, bytes) in [(0, JPEG), (1, JP2), (1, J2K)] {
        let wire = record(&[image(&header(encoding), &[], bytes)?])?;
        let parsed = FaceRecord::parse(&wire)?;
        let view = parsed.view()?;
        assert_eq!(
            &wire[..8],
            b"FAC\0".iter().chain(b"010\0").copied().collect::<Vec<_>>()
        );
        assert_eq!(view.images().len(), 1);
        assert_eq!(view.images()[0].image_bytes(), bytes);
        assert_eq!(view.images()[0].header().width(), 2);
        assert_eq!(view.images()[0].header().height(), 2);
        assert_eq!(parsed.encode_lds()?.as_slice(), wire);
    }
    let wire = record(&[image(&header(0), &[], JPEG)?])?;
    assert_eq!(
        &wire[..18],
        &[
            0x46, 0x41, 0x43, 0, 0x30, 0x31, 0x30, 0, 0, 0, 1, 0x9a, 0, 1, 0, 0, 1, 0x8c
        ]
    );
    Ok(())
}
#[test]
fn every_image_is_retained_and_later_invalid_images_are_rejected() -> Result<(), Reason> {
    let jpeg = image(&header(0), &[], JPEG)?;
    let jp2 = image(&header(1), &[], JP2)?;
    let wire = record(&[jpeg.clone(), jp2])?;
    let parsed = FaceRecordView::parse(&wire)?;
    assert_eq!(parsed.images()[0].image_bytes(), JPEG);
    assert_eq!(parsed.images()[1].image_bytes(), JP2);
    let mut invalid = header(0);
    invalid[14] = 99;
    assert_eq!(
        FaceRecordView::parse(&record(&[jpeg, image(&invalid, &[], JPEG)?])?).err(),
        Some(Reason::ImageType)
    );
    Ok(())
}
#[test]
fn identifier_version_total_and_image_lengths_are_independent() -> Result<(), Reason> {
    let valid = record(&[image(&header(0), &[], JPEG)?])?;
    for (offset, value, reason) in [(0, 0, Reason::Identifier), (4, 0, Reason::Version)] {
        let mut wire = valid.clone();
        wire[offset] = value;
        assert_eq!(FaceRecordView::parse(&wire).err(), Some(reason));
    }
    let mut too_long = valid.clone();
    too_long[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        FaceRecordView::parse(&too_long).err(),
        Some(Reason::Truncated)
    );
    let mut tail = valid;
    tail.push(0);
    let read = FaceRecordView::read(&tail)?;
    assert_eq!(read.trailing_bytes(), &[0]);
    assert_eq!(read.validate_declared_length(), Ok(()));
    assert_eq!(
        FaceRecordView::parse(&tail).err(),
        Some(Reason::RecordLength)
    );
    Ok(())
}
#[test]
fn image_counts_are_nonzero_exact_and_bounded() -> Result<(), Reason> {
    assert_eq!(
        FaceRecordView::parse(&record(&[])?).err(),
        Some(Reason::ImageCount)
    );
    let item = image(
        &header(0),
        &[],
        &[0xff, 0xd8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    )?;
    let maximum = vec![item.clone(); usize::from(MAX_FACE_IMAGES)];
    assert_eq!(
        FaceRecordView::parse(&record(&maximum)?)?.images().len(),
        usize::from(MAX_FACE_IMAGES)
    );
    let over = usize::from(MAX_FACE_IMAGES)
        .checked_add(1)
        .ok_or(Reason::ArithmeticOverflow)?;
    assert_eq!(
        FaceRecordView::parse(&record(&vec![item.clone(); over])?).err(),
        Some(Reason::ImageCount)
    );
    let mut mismatch = record(&[item])?;
    mismatch[12..14].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        FaceRecordView::parse(&mismatch).err(),
        Some(Reason::Truncated)
    );
    Ok(())
}
#[test]
fn feature_counts_cannot_consume_image_headers_or_escape_their_blocks() -> Result<(), Reason> {
    let point = [1, 0xc1, 0, 1, 0, 1, 0, 0];
    let points = vec![point; usize::from(MAX_FACE_LANDMARKS)];
    let wire = image(&header(0), &points, JPEG)?;
    assert_eq!(
        FaceImageView::parse(&wire)?.landmarks().len(),
        usize::from(MAX_FACE_LANDMARKS)
    );
    let mut bad = wire;
    bad[4..6].copy_from_slice(
        &MAX_FACE_LANDMARKS
            .checked_add(1)
            .ok_or(Reason::ArithmeticOverflow)?
            .to_be_bytes(),
    );
    assert_eq!(
        FaceImageView::parse(&bad).err(),
        Some(Reason::LandmarkCount)
    );
    let mut missing = image(&header(0), &[], JPEG)?;
    missing[4..6].copy_from_slice(&MAX_FACE_LANDMARKS.to_be_bytes());
    assert_eq!(
        FaceImageView::parse(&missing).err(),
        Some(Reason::Truncated)
    );
    Ok(())
}
#[test]
fn every_truncation_including_reserved_landmark_bytes_has_a_typed_failure() -> Result<(), Reason> {
    let wire = record(&[image(&header(0), &[[1, 0xc1, 0, 1, 0, 1, 0, 0]], JPEG)?])?;
    for length in 0..wire.len() {
        assert!(FaceRecordView::parse(&wire[..length]).is_err());
    }
    let wire = image(&header(0), &[[1, 0xc1, 0, 1, 0, 1, 0, 0]], JPEG)?;
    for length in 0..wire.len() {
        assert!(FaceImageView::parse(&wire[..length]).is_err());
    }
    Ok(())
}
#[test]
fn per_image_and_record_byte_budgets_apply_before_copying() -> Result<(), Reason> {
    let mut payload = vec![0; MAX_FACE_IMAGE_BYTES];
    payload[..3].copy_from_slice(&[0xff, 0xd8, 0xff]);
    FaceRecord::parse(&record(&[image(&header(0), &[], &payload)?])?)?;
    payload.push(0);
    assert_eq!(
        FaceRecord::parse(&record(&[image(&header(0), &[], &payload)?])?).err(),
        Some(Reason::ImageTooLarge)
    );
    assert_eq!(
        FaceRecord::parse(&vec![
            0;
            MAX_FACE_RECORD_BYTES
                .checked_add(1)
                .ok_or(Reason::ArithmeticOverflow)?
        ])
        .err(),
        Some(Reason::RecordTooLarge)
    );
    Ok(())
}
#[test]
fn validated_construction_has_explicit_record_image_and_landmark_encoders() -> Result<(), Reason> {
    let attrs = FaceImageHeader::parse(&header(0))?;
    let point = Landmark::parse(&[1, 0xc1, 0, 1, 0, 1, 0, 0])?;
    let img = FaceImage::new(&attrs, &[point], JPEG)?;
    let expected = image(&header(0), &[[1, 0xc1, 0, 1, 0, 1, 0, 0]], JPEG)?;
    assert_eq!(img.encode_lds()?.as_slice(), expected);
    let fac = FaceRecord::new(&[img])?;
    assert_eq!(fac.raw(), record(&[expected])?);
    assert_eq!(FaceRecord::new(&[]).err(), Some(Reason::ImageCount));
    Ok(())
}
