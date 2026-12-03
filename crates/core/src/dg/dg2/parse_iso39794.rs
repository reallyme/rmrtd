// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::Dg2Validation;
use crate::errors::{DataGroupValidationError, ModernFaceErrorReason as R};
use crate::memory::sensitive_bytes_from_slice_limited;
use crate::models::iso39794_face::{FaceBlockKind, FaceBlockView, FaceProfile};
use crate::models::{FaceImageDataType, FaceImageInfo, ImageMimeType};

pub(super) fn parse_iso_39794_5(
    data: &[u8],
    nr_images: u8,
    profile: FaceProfile,
) -> Result<Dg2Validation, DataGroupValidationError> {
    let view = FaceBlockView::parse(FaceBlockKind::Data, data, profile)?;
    let images = view.images()?;
    let image = images.first().ok_or(R::UnsupportedRepresentation)?;
    let mime = image.known_mime().ok_or(R::UnsupportedImageFormat)?;
    let image_data_type = match mime {
        ImageMimeType::Jpeg => 0,
        ImageMimeType::Jpeg2000 => 1,
        _ => return Err(R::UnsupportedImageFormat.into()),
    };
    let (width, height) = image.dimensions()?.unwrap_or((0, 0));
    // These compatibility slots contain no translated identity/pose/property
    // claims. The authoritative modern record and optional values are retained
    // separately; only the explicitly identical image encoding is projected.
    let face_image_info = FaceImageInfo {
        image_data_type: Some(if image_data_type == 0 {
            FaceImageDataType::Jpeg
        } else {
            FaceImageDataType::Jpeg2000
        }),
        ..FaceImageInfo::default()
    };
    let image_data = image.image_bytes();
    Ok(Dg2Validation {
        face_records: Vec::new(),
        modern_faces: Vec::new(),
        primary_format: crate::dg::biometric::BiometricFormat::Face39794,
        nr_images,
        parsed_record_count: 1,
        version_number: 0,
        length_of_record: u32::try_from(data.len()).map_err(|_| R::Arithmetic)?,
        number_of_facial_images: u16::try_from(images.len()).map_err(|_| R::Arithmetic)?,
        facial_record_data_length: u32::try_from(image_data.len()).map_err(|_| R::Arithmetic)?,
        nr_feature_points: 0,
        gender: 0,
        eye_color: 0,
        hair_color: 0,
        feature_mask: 0,
        expression: 0,
        pose_angle: 0,
        pose_angle_uncertainty: 0,
        face_image_type: 0,
        image_data_type,
        image_width: width,
        image_height: height,
        image_color_space: 0,
        source_type: 0,
        device_type: 0,
        quality: 0,
        image_mime_type: mime,
        image_data: sensitive_bytes_from_slice_limited(
            image_data,
            crate::errors::ValidationContext::Dg2ImagePayload,
            crate::models::iso39794_face::MAX_MODERN_FACE_IMAGE_BYTES,
        )?,
        face_image_info,
        biometric_payload_length: data.len(),
        image_payload_length: image_data.len(),
    })
}
