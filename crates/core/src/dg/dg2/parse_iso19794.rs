// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{Dg2FaceRecord, Dg2Validation};
use crate::errors::{DataGroupValidationError, FaceErrorReason};
use crate::memory::sensitive_bytes_from_slice_limited;
use crate::models::face_record::FaceRecord;
use crate::models::{FaceImageInfo, FaceImageInfoCodes};

pub(super) fn parse_iso_19794_5(
    data: &[u8],
    nr_images: u8,
) -> Result<Dg2Validation, DataGroupValidationError> {
    let record = FaceRecord::parse(data)?;
    let view = record.view()?;
    let first = view.images().first().ok_or(FaceErrorReason::ImageCount)?;
    let header = first.header();
    let pose = header.pose();
    let mut faces = Vec::new();
    faces
        .try_reserve_exact(1)
        .map_err(|_| FaceErrorReason::AllocationFailed)?;
    let mut output = Dg2Validation {
        nr_images,
        modern_faces: Vec::new(),
        primary_format: crate::dg::biometric::BiometricFormat::Face19794,
        parsed_record_count: 1,
        version_number: u32::from_be_bytes(crate::models::face_record::FACE_FORMAT_VERSION),
        length_of_record: u32::try_from(data.len())
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?,
        number_of_facial_images: u16::try_from(view.images().len())
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?,
        facial_record_data_length: u32::try_from(first.raw().len())
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?,
        nr_feature_points: u16::try_from(first.landmarks().len())
            .map_err(|_| FaceErrorReason::ArithmeticOverflow)?,
        gender: header.sex_code(),
        eye_color: header.eye_colour_code(),
        hair_color: header.hair_colour_code(),
        feature_mask: header.property_bits(),
        expression: header.expression_code(),
        pose_angle: pack(pose.encoded_angles()),
        pose_angle_uncertainty: pack(pose.encoded_uncertainties()),
        face_image_type: header.image_type_code(),
        image_data_type: header.encoding_code(),
        image_width: header.width(),
        image_height: header.height(),
        image_color_space: header.colour_space_code(),
        source_type: header.source_type_code(),
        device_type: header.device_type(),
        quality: header.quality(),
        image_mime_type: first.mime_type()?,
        image_data: sensitive_bytes_from_slice_limited(
            first.image_bytes(),
            crate::errors::ValidationContext::Dg2ImagePayload,
            crate::models::face_record::MAX_FACE_IMAGE_BYTES,
        )?,
        face_image_info: FaceImageInfo::from_codes(FaceImageInfoCodes {
            expression: header.expression_code(),
            eye_color: header.eye_colour_code(),
            face_image_type: header.image_type_code(),
            features: header.property_bits(),
            hair_color: header.hair_colour_code(),
            image_color_space: header.colour_space_code(),
            image_data_type: header.encoding_code(),
            source_type: header.source_type_code(),
        }),
        biometric_payload_length: data.len(),
        image_payload_length: first.image_bytes().len(),
        face_records: Vec::new(),
    };
    drop(view);
    faces.push(Dg2FaceRecord {
        template_index: 0,
        record,
    });
    output.face_records = faces;
    Ok(output)
}
fn pack(bytes: &[u8; 3]) -> u32 {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
}
