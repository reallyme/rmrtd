// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "dg2/parse_iso19794.rs"]
mod iso19794;
use iso19794::parse_iso_19794_5;
#[path = "dg2/read_portrait.rs"]
mod read_portrait;
pub use read_portrait::read_dg2_portrait;
#[path = "dg2/parse_iso39794.rs"]
mod iso39794;
use crate::dg::biometric::{BiometricDataGroupView, BiometricFormat};
use crate::errors::{BiometricErrorReason, DataGroupValidationError};
use crate::memory::SensitiveBytes;
use crate::models::{FaceImageInfo, ImageMimeType};
use crate::parsing::ber_tlv::parse_tlv_exact;
use iso39794::parse_iso_39794_5;

#[path = "dg2/extract_fields.rs"]
mod accessors;
pub const DG2_TAG: u32 = 0x75;
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Dg2Validation {
    pub(crate) nr_images: u8,
    pub(crate) parsed_record_count: usize,
    pub(crate) version_number: u32,
    pub(crate) length_of_record: u32,
    pub(crate) number_of_facial_images: u16,
    pub(crate) facial_record_data_length: u32,
    pub(crate) nr_feature_points: u16,
    pub(crate) gender: u8,
    pub(crate) eye_color: u8,
    pub(crate) hair_color: u8,
    pub(crate) feature_mask: u32,
    pub(crate) expression: u16,
    pub(crate) pose_angle: u32,
    pub(crate) pose_angle_uncertainty: u32,
    pub(crate) face_image_type: u8,
    pub(crate) image_data_type: u8,
    pub(crate) image_width: u16,
    pub(crate) image_height: u16,
    pub(crate) image_color_space: u8,
    pub(crate) source_type: u8,
    pub(crate) device_type: u16,
    pub(crate) quality: u16,
    #[zeroize(skip)]
    pub(crate) image_mime_type: ImageMimeType,
    pub(crate) image_data: SensitiveBytes,
    pub(crate) face_image_info: FaceImageInfo,
    pub(crate) biometric_payload_length: usize,
    pub(crate) image_payload_length: usize,
    pub(crate) face_records: Vec<Dg2FaceRecord>,
    pub(crate) modern_faces: Vec<Dg2ModernFace>,
    #[zeroize(skip)]
    pub(crate) primary_format: BiometricFormat,
}

pub fn validate_dg2(bytes: &[u8]) -> Result<Dg2Validation, DataGroupValidationError> {
    let root = parse_tlv_exact(bytes)?;
    if root.tag != DG2_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG2_TAG,
            actual: root.tag,
        });
    }
    let container = BiometricDataGroupView::parse(bytes)?;
    let records = container.group().templates();
    let count = u8::try_from(records.len()).map_err(|_| BiometricErrorReason::CountRange)?;
    let mut primary = None;
    // The shared container checks every header/tag/count before any face image
    // owner is created. Each bounded record is then validated by its own format.
    let mut faces = Vec::new();
    faces
        .try_reserve_exact(records.len())
        .map_err(|_| crate::errors::FaceErrorReason::AllocationFailed)?;
    let mut modern = Vec::new();
    modern
        .try_reserve_exact(records.len())
        .map_err(|_| crate::errors::ModernFaceErrorReason::Allocation)?;
    for (index, record) in records.iter().enumerate() {
        if record.format() == BiometricFormat::Face39794 {
            let profile = if index == 0 {
                crate::models::iso39794_face::FaceProfile::EmrtdPrimary
            } else {
                crate::models::iso39794_face::FaceProfile::EmrtdAdditional
            };
            modern.push(Dg2ModernFace::parse(record.data(), index, profile)?);
            if primary.is_none() {
                primary = Some(parse_iso_39794_5(record.data(), count, profile)?);
            }
            continue;
        }
        let mut parsed = match record.format() {
            BiometricFormat::Face19794 => parse_iso_19794_5(record.data(), count)?,
            _ => return Err(BiometricErrorReason::BiometricType.into()),
        };
        for face in &mut parsed.face_records {
            face.template_index = u8::try_from(index)
                .map_err(|_| crate::errors::FaceErrorReason::ArithmeticOverflow)?;
        }
        faces.append(&mut parsed.face_records);
        parsed.parsed_record_count = records.len();
        if primary.is_none() {
            primary = Some(parsed);
        }
    }
    let mut output = primary.ok_or(BiometricErrorReason::CountRange)?;
    output.face_records = faces;
    output.modern_faces = modern;
    output.parsed_record_count = records.len();
    Ok(output)
}

impl std::fmt::Debug for Dg2Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg2Validation([REDACTED])")
    }
}

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Dg2FaceRecord {
    pub(crate) template_index: u8,
    pub(crate) record: crate::models::face_record::FaceRecord,
}
impl Dg2FaceRecord {
    pub fn template_index(&self) -> u8 {
        self.template_index
    }
    pub fn record(&self) -> &crate::models::face_record::FaceRecord {
        &self.record
    }
}
impl std::fmt::Debug for Dg2FaceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg2FaceRecord([REDACTED])")
    }
}

/// Compatibility cloning creates an independent erasing evidence copy. The
/// general FaceBlock owner itself deliberately has no implicit Clone API.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Dg2ModernFace {
    raw: SensitiveBytes,
    template_index: u8,
    #[zeroize(skip)]
    profile: crate::models::iso39794_face::FaceProfile,
}
impl Dg2ModernFace {
    fn parse(
        raw: &[u8],
        index: usize,
        profile: crate::models::iso39794_face::FaceProfile,
    ) -> Result<Self, DataGroupValidationError> {
        use crate::models::iso39794_face::{FaceBlockKind, FaceBlockView};
        FaceBlockView::parse(FaceBlockKind::Data, raw, profile)?;
        Ok(Self {
            raw: crate::models::iso39794_face::copy_evidence(raw)?,
            template_index: u8::try_from(index)
                .map_err(|_| crate::errors::ModernFaceErrorReason::Arithmetic)?,
            profile,
        })
    }
    pub fn template_index(&self) -> u8 {
        self.template_index
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(
        &self,
    ) -> Result<crate::models::iso39794_face::FaceBlockView<'_>, crate::errors::ModernFaceErrorReason>
    {
        crate::models::iso39794_face::FaceBlockView::parse(
            crate::models::iso39794_face::FaceBlockKind::Data,
            &self.raw,
            self.profile,
        )
    }
}
impl std::fmt::Debug for Dg2ModernFace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg2ModernFace([REDACTED])")
    }
}
