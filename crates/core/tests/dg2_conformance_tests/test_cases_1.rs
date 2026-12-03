// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::DataGroupValidationError;
use rmrtd_core::dg::dg2::{Dg2Validation, validate_dg2};
use rmrtd_core::{
    FaceImageDataType, FaceImageExpression, FaceImageEyeColor, FaceImageHairColor,
    FaceImageSourceType, ImageMimeType,
};

use super::{
    build_dg2_from_iso_payload, build_dg2_from_iso_payload_with_header, build_dg2_with_block_tag,
    build_dg2_with_two_biometric_records, build_iso_payload, build_iso39794_payload, tlv,
};
#[test]
fn parses_dg2_with_5f2e_and_jpeg2000_codestream() -> Result<(), DataGroupValidationError> {
    let dg2 = build_dg2_with_block_tag([0x5F, 0x2E], &[0xFF, 0x4F, 0xFF, 0x51]);
    let parsed: Dg2Validation = validate_dg2(&dg2)?;

    assert_eq!(parsed.nr_images(), 1);
    assert_eq!(parsed.parsed_record_count(), 1);
    assert_eq!(parsed.version_number(), 0x30313000);
    assert_eq!(parsed.length_of_record(), 1070);
    assert_eq!(parsed.number_of_facial_images(), 1);
    assert_eq!(parsed.nr_feature_points(), 0);
    assert_eq!(parsed.gender(), 1);
    assert_eq!(parsed.eye_color(), 2);
    assert_eq!(parsed.hair_color(), 3);
    assert_eq!(parsed.feature_mask(), 0);
    assert_eq!(parsed.expression(), 0);
    assert_eq!(parsed.pose_angle(), 0);
    assert_eq!(parsed.pose_angle_uncertainty(), 0);
    assert_eq!(parsed.facial_record_data_length(), 1056);
    assert_eq!(parsed.face_image_type(), 0);
    assert_eq!(parsed.image_data_type(), 1);
    assert_eq!(parsed.image_width(), 128);
    assert_eq!(parsed.image_height(), 160);
    assert_eq!(parsed.image_color_space(), 0);
    assert_eq!(parsed.source_type(), 7);
    assert_eq!(parsed.device_type(), 9);
    assert_eq!(parsed.quality(), 0);
    assert_eq!(parsed.biometric_payload_length(), 1070);
    assert_eq!(parsed.image_payload_length(), 1024);
    assert_eq!(parsed.image_mime_type(), ImageMimeType::Jpeg2000);
    assert!(parsed.image_data().starts_with(&[0xFF, 0x4F, 0xFF, 0x51]));
    assert_eq!(
        parsed.face_image_info().expression,
        Some(FaceImageExpression::Unspecified)
    );
    assert_eq!(
        parsed.face_image_info().eye_color,
        Some(FaceImageEyeColor::Blue)
    );
    assert_eq!(
        parsed.face_image_info().hair_color,
        Some(FaceImageHairColor::Blonde)
    );
    assert_eq!(parsed.face_image_info().features, None);
    assert_eq!(
        parsed.face_image_info().face_image_type,
        Some(rmrtd_core::FaceImageType::Basic)
    );
    assert_eq!(
        parsed.face_image_info().image_data_type,
        Some(FaceImageDataType::Jpeg2000)
    );
    assert_eq!(
        parsed.face_image_info().image_color_space,
        Some(rmrtd_core::FaceImageColorSpace::Unspecified)
    );
    assert_eq!(
        parsed.face_image_info().source_type,
        Some(FaceImageSourceType::Unknown)
    );
    Ok(())
}

#[test]
fn parses_dg2_with_multiple_biometric_records() -> Result<(), DataGroupValidationError> {
    let payload = build_iso_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    let dg2 = build_dg2_with_two_biometric_records(&payload);
    let parsed = validate_dg2(&dg2)?;
    assert_eq!(parsed.nr_images(), 2);
    assert_eq!(parsed.parsed_record_count(), 2);
    Ok(())
}

#[test]
fn rejects_dg2_with_7f2e_when_sbh_declares_iso19794() -> Result<(), DataGroupValidationError> {
    let mut payload = build_iso_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    payload[0..4].copy_from_slice(&[0x46, 0x41, 0x43, 0x00]); // FAC\0
    let sbh_header_with_format_type_19794 = [tlv(&[0x87], &[1, 1]), tlv(&[0x88], &[0, 8])].concat();
    let dg2 = build_dg2_from_iso_payload_with_header(
        [0x7F, 0x2E],
        &payload,
        &sbh_header_with_format_type_19794,
    );

    assert_eq!(
        validate_dg2(&dg2).err(),
        Some(rmrtd_core::errors::BiometricErrorReason::EncodingMismatch.into())
    );
    Ok(())
}

#[test]
fn parses_dg2_with_feature_points_and_skips_feature_block() -> Result<(), DataGroupValidationError>
{
    let mut payload = vec![
        0x46, 0x41, 0x43, 0x00, // FAC\0
        0x00, 0x00, 0x00, 0x01, // versionNumber
        0x00, 0x00, 0x00, 0x36, // lengthOfRecord = 54
        0x00, 0x01, // numberOfFacialImages
        0x00, 0x00, 0x00, 0x22, // facialRecordDataLength
        0x00, 0x01, // nrFeaturePoints = 1
        0x01, // gender
        0x02, // eyeColor
        0x03, // hairColor
        0x00, 0x00, 0x00, // featureMask
        0x00, 0x00, // expression
        0x00, 0x00, 0x00, // poseAngle
        0x00, 0x00, 0x00, // poseAngleUncertainty
    ];
    payload.extend_from_slice(&[1, 0xc1, 0, 1, 0, 1, 0, 0]); // one feature-point block
    payload.extend_from_slice(&[
        0x00, // faceImageType
        0x01, // imageDataType
        0x00, 0x80, // imageWidth
        0x00, 0xA0, // imageHeight
        0x00, // imageColorSpace
        0x07, // sourceType
        0x00, 0x09, // deviceType
        0x00, 0x00, // quality
        0xFF, 0x4F, 0xFF, 0x51, // JPEG2000 codestream header
    ]);
    payload.extend_from_slice(&vec![0x00; 1020]);

    let dg2 = build_dg2_from_iso_payload([0x5F, 0x2E], &super::finish_payload(payload));

    let parsed = validate_dg2(&dg2)?;
    assert_eq!(parsed.nr_feature_points(), 1);
    assert!(parsed.image_data().starts_with(&[0xFF, 0x4F, 0xFF, 0x51]));
    Ok(())
}

#[test]
fn parses_dg2_with_7f2e_iso39794_application5_payload() -> Result<(), DataGroupValidationError> {
    let iso39794 = build_iso39794_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    let dg2 = build_dg2_from_iso_payload([0x7F, 0x2E], &iso39794);
    let parsed = validate_dg2(&dg2)?;

    assert_eq!(parsed.nr_images(), 1);
    assert_eq!(parsed.number_of_facial_images(), 1);
    assert_eq!(parsed.image_data_type(), 1);
    assert_eq!(parsed.image_payload_length(), 1024);
    assert_eq!(
        parsed.face_image_info().image_data_type,
        Some(FaceImageDataType::Jpeg2000)
    );
    Ok(())
}

#[test]
fn rejects_dg2_with_7f2e_iso39794_missing_application5_tag() {
    let not_app5 = tlv(&[0xA1], &tlv(&[0x30], &[]));
    let dg2 = build_dg2_from_iso_payload([0x7F, 0x2E], &not_app5);
    let result = validate_dg2(&dg2);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::Biometric(
            rmrtd_core::errors::BiometricErrorReason::DataBlockWrapper
        ))
    ));
}

#[test]
fn rejects_dg2_with_7f2e_iso39794_missing_version_block() {
    let mut image_data = vec![0xFF, 0x4F, 0xFF, 0x51];
    image_data.resize(1024, 0x00);
    let image_octet_string = tlv(&[0x04], &image_data);
    let representation = tlv(&[0x30], &image_octet_string);
    let representations = tlv(&[0x30], &representation);
    let representations_ctx = tlv(&[0xA1], &representations);
    let app5 = tlv(&[0x65], &representations_ctx);
    let iso39794 = tlv(&[0xA1], &app5);
    let dg2 = build_dg2_from_iso_payload([0x7F, 0x2E], &iso39794);

    let result = validate_dg2(&dg2);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::MissingField
            )
        ))
    ));
}

#[test]
fn rejects_dg2_with_7f2e_iso39794_multiple_representation_blocks() {
    let mut image_data = vec![0xFF, 0x4F, 0xFF, 0x51];
    image_data.resize(1024, 0x00);
    let image_octet_string = tlv(&[0x04], &image_data);
    let representation = tlv(&[0x30], &image_octet_string);
    let representations = tlv(&[0x30], &representation);
    let version = [tlv(&[0x80], &[3]), tlv(&[0x81], &[7, 0xe3])].concat();
    let version_ctx = tlv(&[0xA0], &version);
    let representations_ctx_1 = tlv(&[0xA1], &representations);
    let representations_ctx_2 = tlv(&[0xA1], &representations);
    let mut app5_value = Vec::with_capacity(
        version_ctx.len() + representations_ctx_1.len() + representations_ctx_2.len(),
    );
    app5_value.extend_from_slice(&version_ctx);
    app5_value.extend_from_slice(&representations_ctx_1);
    app5_value.extend_from_slice(&representations_ctx_2);
    let app5 = tlv(&[0x65], &app5_value);
    let iso39794 = tlv(&[0xA1], &app5);
    let dg2 = build_dg2_from_iso_payload([0x7F, 0x2E], &iso39794);

    let result = validate_dg2(&dg2);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::DuplicateField
            )
        ))
    ));
}

#[test]
fn rejects_dg2_with_7f2e_iso39794_invalid_version_block_structure() {
    let mut image_data = vec![0xFF, 0x4F, 0xFF, 0x51];
    image_data.resize(1024, 0x00);
    let image_octet_string = tlv(&[0x04], &image_data);
    let representation = tlv(&[0x30], &image_octet_string);
    let representations = tlv(&[0x30], &representation);
    let malformed_version_ctx = tlv(&[0xA0], &tlv(&[0x04], &[0x01]));
    let representations_ctx = tlv(&[0xA1], &representations);
    let mut app5_value =
        Vec::with_capacity(malformed_version_ctx.len() + representations_ctx.len());
    app5_value.extend_from_slice(&malformed_version_ctx);
    app5_value.extend_from_slice(&representations_ctx);
    let app5 = tlv(&[0x65], &app5_value);
    let iso39794 = tlv(&[0xA1], &app5);
    let dg2 = build_dg2_from_iso_payload([0x7F, 0x2E], &iso39794);

    let result = validate_dg2(&dg2);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::Tag
            )
        ))
    ));
}

#[test]
fn parses_dg2_with_5f2e_and_jpeg2000_bitmap_header() -> Result<(), DataGroupValidationError> {
    let dg2 = build_dg2_with_block_tag(
        [0x5F, 0x2E],
        &[
            0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A,
        ],
    );

    let parsed = validate_dg2(&dg2)?;
    assert_eq!(parsed.image_payload_length(), 1024);
    Ok(())
}

#[test]
fn parses_dg2_with_jpeg_header() -> Result<(), DataGroupValidationError> {
    let dg2 = build_dg2_with_block_tag(
        [0x5F, 0x2E],
        &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46],
    );

    let parsed = validate_dg2(&dg2)?;
    assert_eq!(parsed.image_payload_length(), 1024);
    Ok(())
}

#[test]
fn rejects_dg2_unknown_image_format() {
    let dg2 = build_dg2_with_block_tag([0x5F, 0x2E], &[0x12, 0x34, 0x56, 0x78]);
    let result = validate_dg2(&dg2);
    assert!(matches!(
        result,
        Err(DataGroupValidationError::Face(
            rmrtd_core::errors::FaceErrorReason::ImageEncoding
        ))
    ));
}

#[test]
fn rejects_dg2_when_nr_images_and_biometric_group_order_is_swapped()
-> Result<(), DataGroupValidationError> {
    let iso_payload = build_iso_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    let biometric_block = tlv(&[0x5F, 0x2E], &iso_payload);
    let header = tlv(&[0xA1], &[0x87, 2, 1, 1, 0x88, 2, 0, 8]);
    let mut big_value = Vec::with_capacity(header.len() + biometric_block.len());
    big_value.extend_from_slice(&header);
    big_value.extend_from_slice(&biometric_block);
    let biometric_info_group = tlv(&[0x7F, 0x60], &big_value);
    let nr_images = tlv(&[0x02], &[0x01]);

    let mut face_record_value = Vec::with_capacity(nr_images.len() + biometric_info_group.len());
    face_record_value.extend_from_slice(&biometric_info_group);
    face_record_value.extend_from_slice(&nr_images);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);
    let out = tlv(&[0x75], &face_record);

    assert_eq!(
        validate_dg2(&out).err(),
        Some(rmrtd_core::errors::BiometricErrorReason::Structure.into())
    );
    Ok(())
}

#[test]
fn rejects_dg2_when_biometric_group_children_order_is_swapped()
-> Result<(), DataGroupValidationError> {
    let iso_payload = build_iso_payload(&[0xFF, 0x4F, 0xFF, 0x51]);
    let biometric_block = tlv(&[0x5F, 0x2E], &iso_payload);
    let header = tlv(&[0xA1], &[0x87, 2, 1, 1, 0x88, 2, 0, 8]);
    let mut big_value = Vec::with_capacity(header.len() + biometric_block.len());
    big_value.extend_from_slice(&biometric_block);
    big_value.extend_from_slice(&header);
    let biometric_info_group = tlv(&[0x7F, 0x60], &big_value);
    let nr_images = tlv(&[0x02], &[0x01]);

    let mut face_record_value = Vec::with_capacity(nr_images.len() + biometric_info_group.len());
    face_record_value.extend_from_slice(&nr_images);
    face_record_value.extend_from_slice(&biometric_info_group);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);
    let out = tlv(&[0x75], &face_record);

    assert_eq!(
        validate_dg2(&out).err(),
        Some(rmrtd_core::errors::BiometricErrorReason::HeaderTemplate.into())
    );
    Ok(())
}

#[test]
fn shared_version_decoder_rejects_unknown_modern_generation() -> Result<(), DataGroupValidationError>
{
    let mut payload = build_iso39794_payload(&[0xff, 0x4f, 0xff, 0x51]);
    let header = [0xa0, 7, 0x80, 1, 3, 0x81, 2, 7, 0xe3];
    let offset = payload
        .windows(header.len())
        .position(|v| v == header)
        .ok_or(rmrtd_core::errors::CommonBiometricErrorReason::MissingField)?;
    let position = offset
        .checked_add(4)
        .ok_or(rmrtd_core::errors::CommonBiometricErrorReason::Arithmetic)?;
    payload[position] = 4;
    let dg2 = build_dg2_from_iso_payload([0x7f, 0x2e], &payload);
    assert!(matches!(
        validate_dg2(&dg2),
        Err(DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::UnsupportedVersion
            )
        ))
    ));
    Ok(())
}
#[test]
fn shared_version_decoder_rejects_duplicate_modern_headers() {
    let mut image = vec![0xff, 0x4f, 0xff, 0x51];
    image.resize(1024, 0);
    let representation = tlv(&[0xa1], &tlv(&[0x30], &tlv(&[0x30], &tlv(&[0x04], &image))));
    let version = tlv(
        &[0xa0],
        &[tlv(&[0x80], &[3]), tlv(&[0x81], &[7, 0xe3])].concat(),
    );
    let payload = tlv(
        &[0xa1],
        &tlv(
            &[0x65],
            &[version.clone(), version, representation].concat(),
        ),
    );
    let dg2 = build_dg2_from_iso_payload([0x7f, 0x2e], &payload);
    assert!(matches!(
        validate_dg2(&dg2),
        Err(DataGroupValidationError::ModernFace(
            rmrtd_core::errors::ModernFaceErrorReason::Common(
                rmrtd_core::errors::CommonBiometricErrorReason::DuplicateField
            )
        ))
    ));
}
