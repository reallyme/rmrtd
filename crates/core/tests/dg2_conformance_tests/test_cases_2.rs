// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::DataGroupValidationError;
use rmrtd_core::dg::dg2::validate_dg2;
use rmrtd_core::{
    FaceImageColorSpace, FaceImageDataType, FaceImageExpression, FaceImageEyeColor,
    FaceImageHairColor, FaceImageSourceType, FaceImageType,
};

use super::{
    build_dg2_from_iso_payload, build_dg2_with_block_tag, build_iso_payload,
    build_iso_payload_unpadded, deeply_nested_tlv_with_root,
};
#[test]
fn maps_dg2_face_image_info_codes_with_swift_parity() -> Result<(), DataGroupValidationError> {
    let mut payload = vec![
        0x46, 0x41, 0x43, 0x00, // FAC\0
        0x00, 0x00, 0x00, 0x01, // versionNumber
        0x00, 0x00, 0x00, 0x2E, // lengthOfRecord = 46
        0x00, 0x01, // numberOfFacialImages
        0x00, 0x00, 0x00, 0x1A, // facialRecordDataLength
        0x00, 0x00, // nrFeaturePoints
        0x01, // gender
        0x01, // eyeColor = black
        0x04, // hairColor = brown
        0x00, 0x00, 0x03, // properties specified, glasses
        0x00, 0x01, // expression = neutral
        0x00, 0x00, 0x00, // poseAngle
        0x00, 0x00, 0x00, // poseAngleUncertainty
        0x01, // faceImageType = fullFrontal
        0x01, // imageDataType = jpeg2000
        0x00, 0x80, // imageWidth
        0x00, 0xA0, // imageHeight
        0x03, // imageColorSpace = gray8
        0x04, // sourceType = videoFrameUnknownSource
        0x00, 0x09, // deviceType
        0x00, 0x00, // quality
    ];
    payload.extend_from_slice(&[0xFF, 0x4F, 0xFF, 0x51]); // JPEG2000 codestream header
    payload.extend_from_slice(&vec![0x00; 1020]);
    let dg2 = build_dg2_from_iso_payload([0x5F, 0x2E], &super::finish_payload(payload));
    let parsed = validate_dg2(&dg2)?;

    assert_eq!(
        parsed.face_image_info().expression,
        Some(FaceImageExpression::Neutral)
    );
    assert_eq!(
        parsed.face_image_info().eye_color,
        Some(FaceImageEyeColor::Black)
    );
    assert_eq!(
        parsed.face_image_info().face_image_type,
        Some(FaceImageType::FullFrontal)
    );
    assert_eq!(parsed.face_image_info().features, None);
    assert_eq!(
        parsed.face_image_info().hair_color,
        Some(FaceImageHairColor::Brown)
    );
    assert_eq!(
        parsed.face_image_info().image_color_space,
        Some(FaceImageColorSpace::Gray8)
    );
    assert_eq!(
        parsed.face_image_info().image_data_type,
        Some(FaceImageDataType::Jpeg2000)
    );
    assert_eq!(
        parsed.face_image_info().source_type,
        Some(FaceImageSourceType::VideoFrameUnknownSource)
    );
    assert_eq!(parsed.face_image_info().property_mask, 3);
    Ok(())
}

#[test]
fn rejects_dg2_image_payload_above_128kb_limit() {
    let oversized_image = vec![0xAA_u8; (128 * 1024) + 1];
    let dg2 = build_dg2_with_block_tag([0x5F, 0x2E], &oversized_image);
    let result = validate_dg2(&dg2);
    assert_eq!(
        result.err(),
        Some(DataGroupValidationError::Face(
            rmrtd_core::errors::FaceErrorReason::ImageTooLarge
        ))
    );
}

#[test]
fn accepts_bounded_small_encoded_image_evidence() -> Result<(), DataGroupValidationError> {
    let payload = build_iso_payload_unpadded(&[0xff, 0x4f, 0xff, 0x51]);
    let parsed = validate_dg2(&build_dg2_from_iso_payload([0x5f, 0x2e], &payload))?;
    assert_eq!(parsed.image_payload_length(), 12);
    Ok(())
}

#[test]
fn rejects_dg2_when_iso_facial_header_is_invalid_with_typed_invalid_response() {
    let mut payload = build_iso_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    payload[0] = 0x00;
    let dg2 = build_dg2_from_iso_payload([0x5F, 0x2E], &super::finish_payload(payload));
    let result = validate_dg2(&dg2);

    assert_eq!(
        result.err(),
        Some(DataGroupValidationError::Face(
            rmrtd_core::errors::FaceErrorReason::Identifier
        ))
    );
}

#[test]
fn rejects_dg2_when_nesting_depth_exceeds_policy_limit() {
    let application = deeply_nested_tlv_with_root(0x65, 16);
    let payload = super::tlv(&[0xA1], &application);
    let too_deep = build_dg2_from_iso_payload([0x7F, 0x2E], &payload);
    let result = validate_dg2(&too_deep);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::BerTlv(
            rmrtd_core::errors::BerTlvErrorReason::DepthExceeded
        ))
    ));
}
