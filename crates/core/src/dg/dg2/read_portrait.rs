// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::biometric::{BiometricDataGroupView, BiometricFormat};
use crate::errors::{BiometricErrorReason, DataGroupValidationError, FaceErrorReason};
use crate::models::ImageMimeType;
use crate::models::face_record::FaceRecordView;
use crate::models::iso39794_face::{FaceBlockKind, FaceBlockView, FaceProfile};
use crate::parsing::ber_tlv::parse_tlv_exact;

/// Read the primary portrait from bounded DG2 records without altering the evidence.
///
/// Legacy facial totals and uninterpreted metadata are retained by the record
/// reader. Call `validate_dg2` separately when ISO metadata conformance is required.
/// Modern records retain their selected ICAO primary/additional profiles.
/// This operation establishes neither image-decoder safety nor document authenticity.
///
/// # Errors
/// Returns a typed structural, format or resource failure when the envelope or
/// any selected record cannot be read within its declared image-block boundaries.
pub fn read_dg2_portrait(bytes: &[u8]) -> Result<&[u8], DataGroupValidationError> {
    let root = parse_tlv_exact(bytes)?;
    if root.tag != super::DG2_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: super::DG2_TAG,
            actual: root.tag,
        });
    }
    let container = BiometricDataGroupView::parse(bytes)?;
    let mut primary = None;
    for (index, record) in container.group().templates().iter().enumerate() {
        match record.format() {
            BiometricFormat::Face19794 => {
                let face = FaceRecordView::read(record.data())?;
                if index == 0 {
                    primary = Some(
                        face.images()
                            .first()
                            .ok_or(FaceErrorReason::ImageCount)?
                            .image_bytes(),
                    );
                }
            }
            BiometricFormat::Face39794 => {
                let profile = if index == 0 {
                    FaceProfile::EmrtdPrimary
                } else {
                    FaceProfile::EmrtdAdditional
                };
                let face = FaceBlockView::parse(FaceBlockKind::Data, record.data(), profile)?;
                if index == 0 {
                    let images = face.images()?;
                    let image = images
                        .first()
                        .ok_or(crate::errors::ModernFaceErrorReason::UnsupportedRepresentation)?;
                    if !matches!(
                        image.known_mime(),
                        Some(ImageMimeType::Jpeg | ImageMimeType::Jpeg2000)
                    ) {
                        return Err(
                            crate::errors::ModernFaceErrorReason::UnsupportedImageFormat.into()
                        );
                    }
                    image.dimensions()?;
                    primary = Some(image.image_bytes());
                }
            }
            _ => return Err(BiometricErrorReason::BiometricType.into()),
        }
    }
    primary.ok_or_else(|| BiometricErrorReason::CountRange.into())
}
